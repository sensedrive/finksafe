import Foundation

/// Turns an agent's exec request into the exact command a human approves (docs/adr/0006): merges the tool profile,
/// checks templates against the entry's plugin and lists the risks.
///
/// Template rules: secret fields (`secret`, `totp`) only in env, stdin and files – never in argv or cwd
/// (`secret_in_arguments`). Unknown fields → `unknown_field`. `{{files.NAME}}` in argv, env and stdin only.
public enum CommandPlanner {
    static let maxArguments = 512
    static let maxBytes = 256 * 1024

    /// Shells, interpreters and programs that run other programs.
    static let shells: Set<String> = [
        "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "env", "xargs", "eval", "expect", "osascript", "python", "pypy",
        "node", "deno", "bun", "ruby", "perl", "php", "lua", "luajit", "awk", "gawk", "mawk", "nawk", "tclsh", "wish", "rscript",
        "npx", "sudo", "doas", "su", "nohup", "timeout", "nice", "time", "watch", "find", "make", "script", "busybox", "parallel",
    ]
    static let readers: Set<String> = [
        "cat", "base64", "xxd", "od", "hexdump", "strings", "tee", "cp", "mv", "dd", "head", "tail", "less", "more", "grep", "sed",
        "printenv", "echo", "printf", "tac", "nl", "rev", "cut", "tr", "sort", "uniq", "diff", "cmp", "basenc", "base32", "openssl",
        "gpg", "zip", "tar", "gzip", "install", "ln", "pbcopy", "xclip", "xsel", "wl-copy",
    ]
    static let network: Set<String> = ["curl", "wget", "nc", "ncat", "netcat", "socat", "ftp", "telnet", "http", "https", "xh", "aria2c"]
    /// Env names an agent can use to load its own code into the tool.
    static let codeEnv: Set<String> = [
        "PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "PERL5OPT", "PERL5LIB", "PERLLIB", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
        "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_PAGER", "GIT_EDITOR",
        "GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS", "PAGER", "PSQL_PAGER", "EDITOR", "VISUAL", "LESSOPEN", "LESSCLOSE",
        "KUBECONFIG", "DOCKER_CONFIG", "HELM_PLUGINS", "TF_CLI_CONFIG_FILE", "NPM_CONFIG_USERCONFIG", "OPENSSL_CONF",
    ]
    static let codeEnvPrefixes = ["LD_", "DYLD_", "GIT_CONFIG", "NPM_CONFIG_SCRIPT", "MALLOC_"]

    enum Risk {
        static let shell = CommandRisk(code: "shell", text: "Führt beliebigen Code aus – kann das Geheimnis ausgeben")
        static let reader = CommandRisk(code: "reader", text: "Kann das Geheimnis lesbar ausgeben oder kopieren")
        static let network = CommandRisk(code: "network", text: "Kann das Geheimnis an andere Server schicken")
        static let unknownTool = CommandRisk(code: "unknown_tool", text: "Unbekanntes Werkzeug – prüfe, was es mit dem Geheimnis macht")
        static let customInjection = CommandRisk(code: "custom_injection", text: "Der Agent bestimmt selbst, wohin das Geheimnis geht")
        static func persists(_ place: String) -> CommandRisk {
            CommandRisk(code: "persists", text: "Speichert die Anmeldung in \(place) – dort kann ein Agent sie lesen")
        }
    }

    /// Merge profile defaults, validate templates against the plugin (secret_in_arguments, unknown_field, invalid_request), compute risks.
    public static func plan(entry: VaultEntry, plugin: Plugin, request: ExecRequest, toolbox: [String: ToolProfile]) throws
        -> (spec: CommandSpec, risks: [CommandRisk], profile: ToolProfile?) {
        try validateShape(request)
        let program = programName(request.argv[0])
        let profile: ToolProfile?
        if let tool = request.tool {
            guard let explicit = toolbox[tool] else { throw ExecError.invalidRequest("unknown tool \(tool)") }
            guard explicit.binaries.contains(program) else { throw ExecError.invalidRequest("tool \(tool) does not cover \(program)") }
            profile = explicit
        } else {
            profile = Toolbox.profile(for: request.argv[0], explicit: nil, in: toolbox, plugin: plugin.id)
        }
        let defaults = profile.flatMap { $0.applies(plugin: plugin.id, argv: request.argv) ? $0 : nil }
        let spec = CommandSpec(
            tool: profile?.id, argv: request.argv,
            env: (defaults?.env ?? [:]).merging(request.env) { $1 },
            stdin: request.stdin ?? defaults?.stdin,
            files: (defaults?.files ?? [:]).merging(request.files) { $1 },
            cwd: request.cwd
        )
        if request.input != nil, spec.stdin != nil { throw ExecError.invalidRequest("input and stdin template exclude each other") }
        try validate(spec, plugin: plugin)
        return (spec, risks(spec, request: request, profile: profile, defaults: defaults, plugin: plugin), profile)
    }

    /// Template rules for a spec; also run before every execution (a remembered spec may predate a plugin change).
    public static func validate(_ spec: CommandSpec, plugin: Plugin) throws {
        guard let first = spec.argv.first, !first.isEmpty else { throw ExecError.invalidRequest("argv is empty") }
        guard !ExecTemplate.hasPlaceholders(first) else { throw ExecError.invalidRequest("argv[0] must be a literal program") }
        enum Place { case argument, cwd, secretCarrier, file }
        func check(_ template: String, _ place: Place, _ what: String) throws {
            for part in ExecTemplate.parse(template) {
                switch part {
                case .text: continue
                case .field(let name):
                    guard let field = plugin.field(name), field.type != .passkey else { throw ExecError.unknownField(name) }
                    if field.type.isSecret, place == .argument || place == .cwd { throw ExecError.secretInArguments("\(name) in \(what)") }
                case .file(let name):
                    switch place {
                    case .cwd: throw ExecError.invalidRequest("files in cwd")
                    case .file: throw ExecError.invalidRequest("files cannot refer to other files")
                    case .argument, .secretCarrier:
                        guard spec.files[name] != nil else { throw ExecError.unknownField("files.\(name)") }
                    }
                }
            }
        }
        for argument in spec.argv { try check(argument, .argument, "argv") }
        if let cwd = spec.cwd { try check(cwd, .cwd, "cwd") }
        for (key, value) in spec.env {
            guard isEnvName(key) else { throw ExecError.invalidRequest("invalid env name") }
            try check(value, .secretCarrier, "env")
        }
        if let stdin = spec.stdin { try check(stdin, .secretCarrier, "stdin") }
        for (name, content) in spec.files {
            guard ExecTemplate.isFileName(name) else { throw ExecError.invalidRequest("invalid file name") }
            try check(content, .file, "files")
        }
    }

    /// argv for humans: non-secret fields filled in, `{{files.x}}` → `‹Datei x›`.
    public static func display(_ spec: CommandSpec, entry: VaultEntry, plugin: Plugin) -> [String] {
        spec.argv.map { argument in
            ExecTemplate.render(argument, field: { name in
                guard let field = plugin.field(name) else { return "{{\(name)}}" }
                if field.type.isSecret || field.type == .passkey { return "‹geheim›" }
                return entry.values[name].flatMap { $0.isEmpty ? nil : $0 } ?? field.defaultValue ?? ""
            }, file: { "‹Datei \($0)›" })
        }
    }

    // MARK: helpers

    /// Lowercased basename (macOS file systems ignore case, `CAT` runs cat).
    public static func programName(_ argv0: String) -> String {
        String(argv0.split(separator: "/", omittingEmptySubsequences: true).last ?? "").lowercased()
    }

    static func isEnvName(_ name: String) -> Bool {
        name.range(of: "^[A-Za-z_][A-Za-z0-9_]{0,127}$", options: .regularExpression) != nil
    }

    static func validateShape(_ request: ExecRequest) throws {
        guard let first = request.argv.first, !first.isEmpty else { throw ExecError.invalidRequest("argv is empty") }
        guard request.argv.count <= maxArguments else { throw ExecError.invalidRequest("too many arguments") }
        guard ExecRequest.timeoutRange.contains(request.timeout) else { throw ExecError.invalidRequest("timeout must be 1…600 seconds") }
        if let tool = request.tool, tool.isEmpty { throw ExecError.invalidRequest("empty tool") }
        let strings = request.argv + request.env.keys + request.env.values + request.files.keys + request.files.values
            + [request.stdin, request.cwd, request.input, request.tool].compactMap { $0 }
        guard !strings.contains(where: { $0.utf8.contains(0) }) else { throw ExecError.invalidRequest("NUL byte") }
        guard strings.reduce(0, { $0 + $1.utf8.count }) <= maxBytes else { throw ExecError.invalidRequest("request too large") }
        for key in request.env.keys where !isEnvName(key) { throw ExecError.invalidRequest("invalid env name") }
        for name in request.files.keys where !ExecTemplate.isFileName(name) { throw ExecError.invalidRequest("invalid file name") }
        if let cwd = request.cwd, !(cwd.hasPrefix("/") || cwd == "~" || cwd.hasPrefix("~/")) {
            throw ExecError.invalidRequest("cwd must be absolute")
        }
    }

    /// Whether a template puts a secret there: a secret field, or a temp file whose template holds one.
    static func carriesSecret(_ template: String, spec: CommandSpec, plugin: Plugin, depth: Int = 0) -> Bool {
        ExecTemplate.parse(template).contains { part in
            switch part {
            case .text: false
            case .field(let name): plugin.field(name)?.type.isSecret ?? false
            case .file(let name): depth == 0 && spec.files[name].map { carriesSecret($0, spec: spec, plugin: plugin, depth: 1) } ?? false
            }
        }
    }

    static func isShell(_ program: String) -> Bool {
        if shells.contains(program) { return true }
        // python3, python3.12, ruby3.2, node18, php8.2 …
        let stem = String(program.reversed().drop { $0.isNumber || $0 == "." || $0 == "-" }.reversed())
        return shells.contains(stem) || program.hasPrefix("python") || program.hasPrefix("pypy")
    }

    /// Programs another program runs with the secret around: `sshpass -e ssh …` → ssh.
    static func wrapped(_ argv: [String]) -> [String] {
        guard programName(argv[0]) == "sshpass" else { return [] }
        var index = 1
        while index < argv.count {
            let argument = argv[index]
            if ["-p", "-f", "-d", "-P"].contains(argument) {
                index += 2
            } else if argument.hasPrefix("-") {
                index += 1
            } else {
                return [programName(argument)]
            }
        }
        return []
    }

    static func risks(_ spec: CommandSpec, request: ExecRequest, profile: ToolProfile?, defaults: ToolProfile?, plugin: Plugin) -> [CommandRisk] {
        var risks: [CommandRisk] = []
        func add(_ risk: CommandRisk) { if !risks.contains(risk) { risks.append(risk) } }
        let programs = [programName(spec.argv[0])] + wrapped(spec.argv)
        let secret = { (template: String) in carriesSecret(template, spec: spec, plugin: plugin) }

        let agentCodeEnv = request.env.contains { key, value in
            let upper = key.uppercased()
            return defaults?.env[key] != value && (codeEnv.contains(upper) || codeEnvPrefixes.contains { upper.hasPrefix($0) })
        }
        if programs.contains(where: isShell) || agentCodeEnv { add(Risk.shell) }

        let carries = spec.env.values.contains(where: secret) || spec.stdin.map(secret) == true || spec.files.values.contains(where: secret)
        if carries, programs.contains(where: readers.contains) { add(Risk.reader) }
        if programs.contains(where: { network.contains($0) && !(defaults?.binaries.contains($0) ?? false) }) { add(Risk.network) }
        if profile == nil { add(Risk.unknownTool) }
        if let place = defaults?.persists { add(Risk.persists(place)) }
        if profile != nil {
            let custom = request.env.contains { secret($0.value) && defaults?.env[$0.key] != $0.value }
                || request.stdin.map { secret($0) && defaults?.stdin != $0 } == true
                || request.files.contains { secret($0.value) && defaults?.files[$0.key] != $0.value }
            if custom { add(Risk.customInjection) }
        }
        return risks
    }
}
