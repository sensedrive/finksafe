import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Runs an approved command (docs/adr/0006): no shell, minimal environment, the secret only in env, stdin or a temp
/// file (0600 in a private 0700 directory, removed afterwards), own process group, output capped and scrubbed.
public enum CommandRunner {
    /// Per stream; the rest is read and discarded so the child never blocks.
    public static let outputCap = 1 << 20
    /// SIGTERM → SIGKILL delay after a timeout.
    static let killGrace = 3.0
    /// After the child exits, members of its group that keep the output open get this long before SIGKILL.
    static let orphanGrace = 1.0
    static let extraPath = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]

    /// Broker PATH plus the usual install locations.
    public static var searchPath: [String] {
        let own = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init)
        var seen = Set<String>()
        return (own + extraPath).filter { $0.hasPrefix("/") && seen.insert($0).inserted }
    }

    /// Absolute path of a program name in `searchPath`; paths are checked as given.
    public static func resolve(_ program: String) -> String? {
        if program.contains("/") { return isExecutable(program) ? program : nil }
        return searchPath.lazy.map { $0 + "/" + program }.first(where: isExecutable)
    }

    static func isExecutable(_ path: String) -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) && !isDirectory.boolValue
            && access(path, X_OK) == 0
    }

    /// Resolves argv[0] in PATH (broker PATH + /opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin), no shell, minimal env
    /// (PATH, HOME, USER, LANG, TERM=dumb) + rendered env, stdin rendered or input or /dev/null, temp files, 1 MiB cap
    /// per stream, timeout → SIGTERM, 3 s later SIGKILL (process group), both streams scrubbed with every secret of the entry.
    /// `stop` (Not-Aus): SIGKILL to the process group at once, then `ExecError.stopped` instead of a result.
    public static func run(_ spec: CommandSpec, entry: VaultEntry, plugin: Plugin, input: String?, timeout: Double,
                           stop: CommandStop? = nil) async throws -> ExecResult {
        try CommandPlanner.validate(spec, plugin: plugin)
        guard timeout > 0 else { throw ExecError.invalidRequest("timeout") }
        return try await withCheckedThrowingContinuation { continuation in
            let thread = Thread {
                // A child that ignores stdin must not kill the process with SIGPIPE (Linux: thread-directed; Darwin: F_SETNOSIGPIPE).
                var pipeSignal = sigset_t()
                sigemptyset(&pipeSignal)
                sigaddset(&pipeSignal, SIGPIPE)
                pthread_sigmask(SIG_BLOCK, &pipeSignal, nil)
                do {
                    continuation.resume(returning: try execute(spec, entry: entry, plugin: plugin, input: input, timeout: timeout, stop: stop))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
            thread.name = "finksafe-exec"
            thread.start()
        }
    }

    // MARK: preparation

    static func value(_ name: String, entry: VaultEntry, plugin: Plugin, now: Date) throws -> String {
        guard let field = plugin.field(name), field.type != .passkey else { throw ExecError.unknownField(name) }
        let raw = entry.values[name].flatMap { $0.isEmpty ? nil : $0 } ?? field.defaultValue ?? ""
        guard field.type == .totp, !raw.isEmpty else { return raw }
        guard let totp = TOTP.parse(raw) else { throw ExecError.invalidRequest("invalid totp field \(name)") }
        return totp.code(at: now)
    }

    /// Everything the scrubber must remove: secret values, their lines/tokens for multi-line secrets, TOTP seeds and codes.
    static func secrets(entry: VaultEntry, plugin: Plugin, now: Date) -> [String] {
        var values: [String] = []
        for field in plugin.fields where field.type.isSecret {
            guard let value = entry.values[field.key], !value.isEmpty else { continue }
            values.append(value)
            if field.type == .totp, let totp = TOTP.parse(value) {
                values += [Base32.encode(totp.secret), totp.code(at: now)]
            }
            // A key or kubeconfig printed line by line still leaks: every long token counts on its own.
            values += value.split(whereSeparator: { $0.isWhitespace }).map(String.init).filter { $0.count >= 16 }
        }
        return values
    }

    static var baseEnvironment: [String: String] {
        let process = ProcessInfo.processInfo.environment
        var user = process["USER"] ?? ""
        if user.isEmpty, let entry = getpwuid(getuid()), let name = entry.pointee.pw_name { user = String(cString: name) }
        var env = [
            "PATH": searchPath.joined(separator: ":"), "HOME": process["HOME"] ?? NSHomeDirectory(), "USER": user, "TERM": "dumb",
        ]
        #if os(Linux)
        env["LANG"] = "C.UTF-8"
        #else
        env["LANG"] = "en_US.UTF-8"
        #endif
        if let tmp = process["TMPDIR"] { env["TMPDIR"] = tmp }
        return env
    }

    // MARK: execution

    #if os(macOS) || os(Linux)

    static func execute(_ spec: CommandSpec, entry: VaultEntry, plugin: Plugin, input: String?, timeout: Double,
                        stop: CommandStop?) throws -> ExecResult {
        if stop?.isStopped == true { throw ExecError.stopped }
        let now = Date()
        let field = { (name: String) in try value(name, entry: entry, plugin: plugin, now: now) }
        let base = baseEnvironment
        let home = base["HOME"] ?? "/"

        var cwd = home
        if let template = spec.cwd {
            cwd = try ExecTemplate.render(template, field: field, file: { _ in throw ExecError.invalidRequest("files in cwd") })
            if cwd == "~" { cwd = home } else if cwd.hasPrefix("~/") { cwd = home + cwd.dropFirst(1) }
            guard cwd.hasPrefix("/") else { throw ExecError.invalidRequest("cwd must be absolute") }
        }
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: cwd, isDirectory: &isDirectory), isDirectory.boolValue else { throw ExecError.cwdMissing(cwd) }

        let program = spec.argv[0]
        let resolved = program.contains("/") ? resolve(program.hasPrefix("/") ? program : cwd + "/" + program) : resolve(program)
        guard let path = resolved else { throw ExecError.toolMissing(program) }

        // Temp files live only for this run.
        var directory: String?
        defer { if let directory { try? FileManager.default.removeItem(atPath: directory) } }
        var paths: [String: String] = [:]
        if !spec.files.isEmpty {
            directory = try makePrivateDirectory()
            for (name, template) in spec.files {
                let content = try ExecTemplate.render(template, field: field, file: { _ in throw ExecError.invalidRequest("files in files") })
                let filePath = directory! + "/" + name
                try writePrivate(filePath, Data(content.utf8), executable: content.hasPrefix("#!"))
                paths[name] = filePath
            }
        }
        let file = { (name: String) throws -> String in
            guard let path = paths[name] else { throw ExecError.unknownField("files.\(name)") }
            return path
        }

        let argv = try spec.argv.map { try ExecTemplate.render($0, field: field, file: file) }
        var env = base
        for (key, template) in spec.env {
            let rendered = try ExecTemplate.render(template, field: field, file: file)
            // A missing optional field leaves the variable out (empty AWS_SESSION_TOKEN breaks the AWS CLI); literal "" stays.
            if rendered.isEmpty, ExecTemplate.hasPlaceholders(template) { env.removeValue(forKey: key) } else { env[key] = rendered }
        }
        let stdinData: Data? = try spec.stdin.map { Data(try ExecTemplate.render($0, field: field, file: file).utf8) } ?? input.map { Data($0.utf8) }

        let raw = try spawnAndCollect(path: path, argv: argv, env: env.map { "\($0.key)=\($0.value)" }, cwd: cwd, stdin: stdinData,
                                      timeout: timeout, stop: stop)
        // Stopped: nothing of the output goes anywhere.
        if raw.stopped { throw ExecError.stopped }
        return finish(raw, secrets: secrets(entry: entry, plugin: plugin, now: now))
    }

    static func makePrivateDirectory() throws -> String {
        var template = Array((NSTemporaryDirectory().hasSuffix("/") ? NSTemporaryDirectory() : NSTemporaryDirectory() + "/")
            .appending("finksafe-exec.XXXXXX").utf8CString)
        guard let result = template.withUnsafeMutableBufferPointer({ mkdtemp($0.baseAddress!) }) else {
            throw ExecError.spawnFailed("temp directory: errno \(errno)")
        }
        let path = String(cString: result)
        chmod(path, 0o700)
        return path
    }

    static func writePrivate(_ path: String, _ data: Data, executable: Bool) throws {
        let mode: mode_t = executable ? 0o700 : 0o600
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else { throw ExecError.spawnFailed("temp file: errno \(errno)") }
        defer { close(fd) }
        fchmod(fd, mode)
        try data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let written = write(fd, buffer.baseAddress! + offset, buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw ExecError.spawnFailed("temp file: errno \(errno)")
                }
                offset += written
            }
        }
    }

    struct Raw {
        var stdout = Data(), stderr = Data()
        var truncated = false
        var status: Int32?
        var timedOut = false
        var stopped = false
        var durationMs = 0
    }

    static func makePipe() throws -> (read: Int32, write: Int32) {
        var fds: [Int32] = [-1, -1]
        #if os(Linux)
        if let pipe2 = GNU.pipe2 {
            guard pipe2(&fds, O_CLOEXEC) == 0 else { throw ExecError.spawnFailed("pipe: errno \(errno)") }
            return (fds[0], fds[1])
        }
        #endif
        guard pipe(&fds) == 0 else { throw ExecError.spawnFailed("pipe: errno \(errno)") }
        for fd in fds { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        return (fds[0], fds[1])
    }

    #if os(Linux)
    /// glibc extensions the Glibc module does not import (they need _GNU_SOURCE); looked up once at runtime.
    enum GNU {
        typealias AddChdir = @convention(c) (UnsafeMutablePointer<posix_spawn_file_actions_t>, UnsafePointer<CChar>) -> Int32
        typealias AddClosefrom = @convention(c) (UnsafeMutablePointer<posix_spawn_file_actions_t>, Int32) -> Int32
        typealias Pipe2 = @convention(c) (UnsafeMutablePointer<Int32>, Int32) -> Int32

        static func symbol<T>(_ name: String, _ type: T.Type) -> T? {
            dlsym(dlopen(nil, RTLD_NOW), name).map { unsafeBitCast($0, to: type) }
        }
        static let addChdir = symbol("posix_spawn_file_actions_addchdir_np", AddChdir.self)   // glibc 2.29
        static let addClosefrom = symbol("posix_spawn_file_actions_addclosefrom_np", AddClosefrom.self) // glibc 2.34
        static let pipe2 = symbol("pipe2", Pipe2.self)
    }
    #endif

    static func nonBlocking(_ fd: Int32) { _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) }

    static func monotonic() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e9 }

    static func spawnAndCollect(path: String, argv: [String], env: [String], cwd: String, stdin: Data?, timeout: Double,
                                stop: CommandStop? = nil) throws -> Raw {
        let output = try makePipe()
        let errors = try makePipe()
        let input: (read: Int32, write: Int32)
        if stdin != nil {
            input = try makePipe()
        } else {
            let null = open("/dev/null", O_RDONLY | O_CLOEXEC)
            guard null >= 0 else { throw ExecError.spawnFailed("/dev/null") }
            input = (null, -1)
        }
        var childEnds = [input.read, output.write, errors.write]
        var parentEnds = [output.read, errors.read, input.write].filter { $0 >= 0 }
        defer { (childEnds + parentEnds).filter { $0 >= 0 }.forEach { close($0) } }

        let pid = try spawn(path: path, argv: argv, env: env, cwd: cwd, stdin: input.read, stdout: output.write, stderr: errors.write)
        childEnds.forEach { close($0) }
        childEnds = []
        let started = monotonic()

        var raw = Raw()
        var stdoutData = Data(), stderrData = Data(), truncated = false
        var outFD = output.read, errFD = errors.read, inFD = input.write
        [outFD, errFD, inFD].filter { $0 >= 0 }.forEach(nonBlocking)
        #if canImport(Darwin)
        if inFD >= 0 { _ = fcntl(inFD, F_SETNOSIGPIPE, 1) } // SIGPIPE is process-wide here; the thread mask alone does not help
        #endif
        let pending = stdin ?? Data()
        var written = 0
        if inFD >= 0, pending.isEmpty { close(inFD); inFD = -1 }

        var status: Int32?
        var exitedAt: Double?
        var termAt: Double?
        var killAt: Double?
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)

        func drain(_ fd: inout Int32, into data: inout Data) {
            while fd >= 0 {
                let count = read(fd, &buffer, buffer.count)
                if count > 0 {
                    let room = outputCap - data.count
                    if room > 0 { data.append(contentsOf: buffer[0..<min(count, room)]) }
                    if count > room { truncated = true }
                } else if count == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                    close(fd)
                    if let index = parentEnds.firstIndex(of: fd) { parentEnds.remove(at: index) }
                    fd = -1
                } else if errno != EINTR {
                    return
                }
            }
        }
        func closeInput() {
            guard inFD >= 0 else { return }
            close(inFD)
            if let index = parentEnds.firstIndex(of: inFD) { parentEnds.remove(at: index) }
            inFD = -1
        }

        while true {
            if status == nil {
                var value: Int32 = 0
                if waitpid(pid, &value, WNOHANG) == pid {
                    status = value
                    exitedAt = monotonic()
                }
            }
            if status != nil, outFD < 0, errFD < 0 { break }
            let now = monotonic()
            if !raw.stopped, stop?.isStopped == true {
                // Not-Aus: no grace period, the whole group goes now.
                raw.stopped = true
                if killAt == nil {
                    killAt = now
                    kill(-pid, SIGKILL)
                }
            }
            if termAt == nil, killAt == nil, now - started >= timeout {
                raw.timedOut = true
                termAt = now
                kill(-pid, SIGTERM)
            }
            if killAt == nil, let termAt, now - termAt >= killGrace {
                killAt = now
                kill(-pid, SIGKILL)
            }
            if killAt == nil, let exitedAt, now - exitedAt >= orphanGrace {
                killAt = now
                kill(-pid, SIGKILL)
            }
            if let killAt, now - killAt >= 1 {
                // Whatever still holds the pipes escaped the group (setsid); stop reading.
                drain(&outFD, into: &stdoutData)
                drain(&errFD, into: &stderrData)
                break
            }

            var polls: [pollfd] = []
            if outFD >= 0 { polls.append(pollfd(fd: outFD, events: Int16(POLLIN), revents: 0)) }
            if errFD >= 0 { polls.append(pollfd(fd: errFD, events: Int16(POLLIN), revents: 0)) }
            if inFD >= 0 { polls.append(pollfd(fd: inFD, events: Int16(POLLOUT), revents: 0)) }
            if polls.isEmpty {
                usleep(20_000)
                continue
            }
            _ = poll(&polls, nfds_t(polls.count), 50)
            drain(&outFD, into: &stdoutData)
            drain(&errFD, into: &stderrData)
            if inFD >= 0, polls.contains(where: { $0.fd == inFD && $0.revents != 0 }) {
                let count = pending.withUnsafeBytes { write(inFD, $0.baseAddress! + written, pending.count - written) }
                if count > 0 {
                    written += count
                    if written >= pending.count { closeInput() }
                } else if count < 0, errno != EAGAIN, errno != EWOULDBLOCK, errno != EINTR {
                    closeInput() // EPIPE: the child does not read stdin
                }
            }
        }
        closeInput()
        if status == nil {
            if killAt == nil { kill(-pid, SIGKILL) }
            var value: Int32 = 0
            while waitpid(pid, &value, 0) == -1, errno == EINTR {}
            status = value
        }
        raw.status = status
        raw.stdout = stdoutData
        raw.stderr = stderrData
        raw.truncated = truncated
        raw.durationMs = Int((monotonic() - started) * 1000)
        return raw
    }

    static func spawn(path: String, argv: [String], env: [String], cwd: String, stdin: Int32, stdout: Int32, stderr: Int32) throws -> pid_t {
        #if canImport(Darwin)
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        #else
        var actions = posix_spawn_file_actions_t()
        var attributes = posix_spawnattr_t()
        #endif
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }

        posix_spawn_file_actions_adddup2(&actions, stdin, 0)
        posix_spawn_file_actions_adddup2(&actions, stdout, 1)
        posix_spawn_file_actions_adddup2(&actions, stderr, 2)
        var flags = Int32(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK)
        #if canImport(Darwin)
        posix_spawn_file_actions_addchdir_np(&actions, cwd)
        flags |= Int32(POSIX_SPAWN_CLOEXEC_DEFAULT) // only the three descriptors above reach the child
        #else
        guard let addChdir = GNU.addChdir else { throw ExecError.spawnFailed("glibc without posix_spawn_file_actions_addchdir_np") }
        _ = addChdir(&actions, cwd)
        // Only the three descriptors above reach the child.
        if let addClosefrom = GNU.addClosefrom {
            _ = addClosefrom(&actions, 3)
        } else {
            let open = (try? FileManager.default.contentsOfDirectory(atPath: "/proc/self/fd")) ?? []
            for fd in open.compactMap(Int32.init) where fd > 2 { posix_spawn_file_actions_addclose(&actions, fd) }
        }
        #endif
        posix_spawnattr_setflags(&attributes, Int16(flags))
        posix_spawnattr_setpgroup(&attributes, 0)
        var defaults = sigset_t()
        sigemptyset(&defaults)
        for signal in [SIGPIPE, SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCHLD, SIGALRM, SIGUSR1, SIGUSR2] { sigaddset(&defaults, signal) }
        posix_spawnattr_setsigdefault(&attributes, &defaults)
        var mask = sigset_t()
        sigemptyset(&mask)
        posix_spawnattr_setsigmask(&attributes, &mask)

        let cArgv = argv.map { strdup($0) } + [nil]
        let cEnv = env.map { strdup($0) } + [nil]
        defer { (cArgv + cEnv).forEach { free($0) } }
        var pid: pid_t = 0
        let result = posix_spawn(&pid, path, &actions, &attributes, cArgv, cEnv)
        guard result == 0 else {
            if result == ENOENT || result == EACCES || result == ENOEXEC { throw ExecError.toolMissing(path) }
            throw ExecError.spawnFailed("posix_spawn: \(result)")
        }
        return pid
    }

    #else

    static func execute(_ spec: CommandSpec, entry: VaultEntry, plugin: Plugin, input: String?, timeout: Double,
                        stop: CommandStop?) throws -> ExecResult {
        throw ExecError.spawnFailed("not supported on this platform")
    }

    #endif

    // MARK: output

    static func finish(_ raw: Raw, secrets: [String]) -> ExecResult {
        var redacted = 0
        var withheld = false
        func clean(_ data: Data) -> String {
            guard let text = Self.text(data, truncated: raw.truncated) else {
                withheld = true
                return "Binäre Ausgabe (\(data.count) Bytes) wird nicht weitergegeben – sie kann Zugangsdaten enthalten."
            }
            let scrubbed = Scrubber.scrub(text: text, known: secrets)
            redacted += scrubbed.count
            return scrubbed.text
        }
        var exitCode: Int32?
        if let status = raw.status, !raw.timedOut {
            let signal = status & 0x7f
            exitCode = signal == 0 ? (status >> 8) & 0xff : 128 + signal
        }
        let stdout = clean(raw.stdout)
        let stderr = clean(raw.stderr)
        return ExecResult(exitCode: exitCode, stdout: stdout, stderr: stderr, truncated: raw.truncated, redacted: redacted,
                          timedOut: raw.timedOut, durationMs: raw.durationMs, withheld: withheld)
    }

    /// UTF-8 text without NUL bytes, nil for binary. A cut at the cap may split the last character.
    static func text(_ data: Data, truncated: Bool) -> String? {
        guard !data.contains(0) else { return nil }
        for cut in 0...(truncated ? 3 : 0) where cut <= data.count {
            if let text = String(data: data.dropLast(cut), encoding: .utf8) { return text }
        }
        return nil
    }
}
