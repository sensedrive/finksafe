import Foundation

/// How a command-line tool gets the secret of an entry (`toolbox/*.json`, docs/adr/0006).
public struct ToolProfile: Sendable, Codable, Equatable {
    public let id: String
    public let name: String
    /// Program names (basename of argv[0]) this profile covers.
    public let binaries: [String]
    /// Plugin ids of entries the profile's templates fit; for other entries the agent must give env/stdin/files itself.
    public let plugins: [String]
    public let env: [String: String]
    public let stdin: String?
    public let files: [String: String]
    /// German text: where the tool stores the login (e.g. "~/.docker/config.json"); nil = stores nothing.
    public let persists: String?
    /// Package per installer (`brew`, `apt`).
    public let install: [String: String]
    public let examples: [[String]]
    public let help: String?
    /// Profile env/stdin/files apply only when argv contains every one of these arguments (e.g. `--password-stdin`
    /// for `docker login`, so `docker run -i` never gets the password on stdin).
    public let whenArgs: [String]

    public init(id: String, name: String, binaries: [String], plugins: [String] = [], env: [String: String] = [:], stdin: String? = nil,
                files: [String: String] = [:], persists: String? = nil, install: [String: String] = [:], examples: [[String]] = [],
                help: String? = nil, whenArgs: [String] = []) {
        self.id = id
        self.name = name
        self.binaries = binaries
        self.plugins = plugins
        self.env = env
        self.stdin = stdin
        self.files = files
        self.persists = persists
        self.install = install
        self.examples = examples
        self.help = help
        self.whenArgs = whenArgs
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, binaries, plugins, env, stdin, files, persists, install, examples, help
        case whenArgs = "when_args"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decodeIfPresent(String.self, forKey: .name) ?? id
        binaries = try container.decode([String].self, forKey: .binaries)
        plugins = try container.decodeIfPresent([String].self, forKey: .plugins) ?? []
        env = try container.decodeIfPresent([String: String].self, forKey: .env) ?? [:]
        stdin = try container.decodeIfPresent(String.self, forKey: .stdin)
        files = try container.decodeIfPresent([String: String].self, forKey: .files) ?? [:]
        persists = try container.decodeIfPresent(String.self, forKey: .persists)
        install = try container.decodeIfPresent([String: String].self, forKey: .install) ?? [:]
        examples = try container.decodeIfPresent([[String]].self, forKey: .examples) ?? []
        help = try container.decodeIfPresent(String.self, forKey: .help)
        whenArgs = try container.decodeIfPresent([String].self, forKey: .whenArgs) ?? []
    }

    /// Whether the profile's own env/stdin/files are used for this entry and argv.
    public func applies(plugin: String, argv: [String]) -> Bool {
        plugins.contains(plugin) && whenArgs.allSatisfy { argv.dropFirst().contains($0) }
    }

    /// `JSON` for the `toolbox` op (without installation state, which the broker adds).
    public var summary: JSON {
        .object([
            "id": .string(id), "name": .string(name), "binaries": .array(binaries.map { .string($0) }),
            "plugins": .array(plugins.map { .string($0) }), "examples": .array(examples.map { .array($0.map { .string($0) }) }),
            "help": help.map { .string($0) } ?? .null, "persists": persists.map { .string($0) } ?? .null,
            "install": .object(install.mapValues { .string($0) }),
            "env_keys": .array(env.keys.sorted().map { .string($0) }), "stdin": .bool(stdin != nil),
            "files": .array(files.keys.sorted().map { .string($0) }),
        ])
    }
}

public enum Toolbox {
    /// Loads every `*.json` directly in the directories; missing directories are skipped, later ids override earlier ones.
    public static func load(directories: [URL]) throws -> [String: ToolProfile] {
        var profiles: [String: ToolProfile] = [:]
        for directory in directories {
            guard let files = try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) else { continue }
            for file in files.filter({ $0.pathExtension == "json" }).sorted(by: { $0.path < $1.path }) {
                let profile = try parse(Data(contentsOf: file), file: file.lastPathComponent)
                profiles[profile.id] = profile
            }
        }
        return profiles
    }

    public static func parse(_ data: Data, file: String) throws -> ToolProfile {
        func fail(_ message: String) -> PluginError { PluginError(file: file, message: message) }
        let profile: ToolProfile
        do {
            profile = try JSONDecoder().decode(ToolProfile.self, from: data)
        } catch {
            throw fail("invalid tool profile: \(error)")
        }
        guard profile.id.range(of: "^[a-z0-9-]{1,40}$", options: .regularExpression) != nil else { throw fail("id must match [a-z0-9-]{1,40}") }
        guard !profile.binaries.isEmpty, profile.binaries.allSatisfy({ !$0.isEmpty && !$0.contains("/") }) else {
            throw fail("binaries must be program names")
        }
        for name in profile.files.keys where !ExecTemplate.isFileName(name) { throw fail("invalid file name \(name)") }
        for key in profile.env.keys where !CommandPlanner.isEnvName(key) { throw fail("invalid env name \(key)") }
        for template in profile.files.values {
            if ExecTemplate.parse(template).contains(where: { if case .file = $0 { true } else { false } }) {
                throw fail("files cannot refer to other files")
            }
        }
        let templates = Array(profile.env.values) + [profile.stdin].compactMap { $0 } + profile.examples.flatMap { $0 }
        for template in templates {
            for case .file(let name) in ExecTemplate.parse(template) where profile.files[name] == nil {
                throw fail("unknown file {{files.\(name)}}")
            }
        }
        for example in profile.examples {
            guard let program = example.first.map(CommandPlanner.programName), profile.binaries.contains(program) else {
                throw fail("example must start with one of \(profile.binaries)")
            }
        }
        return profile
    }

    /// The profile named `explicit`, else the one whose `binaries` contain the basename of `argv0`. Several matches:
    /// a profile fitting `plugin` first, then by id.
    public static func profile(for argv0: String, explicit: String?, in toolbox: [String: ToolProfile], plugin: String? = nil) -> ToolProfile? {
        if let explicit { return toolbox[explicit] }
        let program = CommandPlanner.programName(argv0)
        return toolbox.values
            .filter { $0.binaries.contains(program) }
            .min { lhs, rhs in
                let left = plugin.map { lhs.plugins.contains($0) } ?? false, right = plugin.map { rhs.plugins.contains($0) } ?? false
                return left != right ? left : lhs.id < rhs.id
            }
    }
}
