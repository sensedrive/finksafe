#if os(macOS) || os(Linux)
import FinksafeCore
import XCTest

/// Running approved commands: injection, no shell, temp files, timeout, caps, scrubbing. Children print lengths and
/// permissions, never the secret; assertions are booleans or counts.
final class ExecRunnerTests: XCTestCase {
    let password = "Sup3r-Secret-Value-42"
    let key = "-----BEGIN TEST KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0MjQy\nZmFrZWZha2VmYWtlZmFrZWZha2VmYWtl\n-----END TEST KEY-----"
    lazy var plugin = try! PluginLoader.parse(Data(ExecPlannerTests.pluginJSON.utf8), file: "db.json")
    lazy var entry = VaultEntry(id: "db", name: "DB", plugin: "db", values: ["host": "db.local", "password": password, "key": key],
                                passkeys: [:], created: Date())

    func run(_ spec: CommandSpec, input: String? = nil, timeout: Double = 20) async throws -> ExecResult {
        try await CommandRunner.run(spec, entry: entry, plugin: plugin, input: input, timeout: timeout)
    }

    func sh(_ script: String, _ arguments: [String] = [], env: [String: String] = [:], stdin: String? = nil, files: [String: String] = [:],
            cwd: String? = nil) -> CommandSpec {
        CommandSpec(argv: ["/bin/sh", "-c", script, "sh"] + arguments, env: env, stdin: stdin, files: files, cwd: cwd)
    }

    func failure(_ spec: CommandSpec) async -> String? {
        do {
            _ = try await run(spec)
            return nil
        } catch let error as ExecError {
            return error.code
        } catch {
            return "\(error)"
        }
    }

    func testEnvInjectionReachesChild() async throws {
        let result = try await run(sh(#"printf '%s' "$SECRET" | wc -c; printf '%s' "$HOST""#, env: ["SECRET": "{{password}}", "HOST": "{{host}}", "EMPTY": "{{user}}"]))
        XCTAssertEqual(result.exitCode, 0)
        XCTAssertEqual(result.stdout.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }, ["\(password.count)", "db.local"])
        XCTAssertFalse(result.stdout.contains(password))
    }

    func testMinimalEnvironment() async throws {
        let result = try await run(sh(#"env | cut -d= -f1 | sort | tr '\n' ' '"#, env: ["EMPTY": "{{user}}", "LITERAL": ""]))
        let names = Set(result.stdout.split(separator: " ").map(String.init))
        XCTAssertTrue(names.isSuperset(of: ["PATH", "HOME", "LANG", "TERM", "LITERAL"]))
        XCTAssertFalse(names.contains("EMPTY")) // missing optional field → variable left out
    }

    func testStdinInjectionAndInput() async throws {
        let injected = try await run(sh(#"IFS= read -r line; printf '%s' "${#line}""#, stdin: "{{password}}"))
        XCTAssertEqual(injected.stdout, "\(password.count)")
        // A child that never reads stdin: EPIPE, no SIGPIPE in this process.
        let ignored = try await run(CommandSpec(argv: ["/usr/bin/true"]), input: String(repeating: "x", count: 2_000_000))
        XCTAssertEqual(ignored.exitCode, 0)
        let input = try await run(CommandSpec(argv: ["/bin/cat"]), input: "hello\n")
        XCTAssertEqual(input.stdout, "hello\n")
        let none = try await run(sh("wc -c"))
        XCTAssertEqual(none.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "0")
    }

    func testTempFileIsPrivateAndRemoved() async throws {
        let result = try await run(sh(#"ls -ln "$1" | cut -c1-10; wc -c < "$1"; ls -ldn "$(dirname "$1")" | cut -c1-10; printf '%s' "$1" >&2"#,
                                      ["{{files.k}}"], files: ["k": "{{password}}"]))
        XCTAssertEqual(result.exitCode, 0)
        let lines = result.stdout.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        XCTAssertEqual(lines, ["-rw-------", "\(password.count)", "drwx------"])
        let path = result.stderr
        XCTAssertTrue(path.hasPrefix("/"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: (path as NSString).deletingLastPathComponent))

        let script = try await run(sh(#"ls -ln "$1" | cut -c1-10; "$1""#, ["{{files.s}}"], files: ["s": "#!/bin/sh\necho ran\n"]))
        XCTAssertEqual(script.stdout, "-rwx------\nran\n")
    }

    func testNoShellExpansion() async throws {
        let result = try await run(CommandSpec(argv: ["/bin/echo", "$HOME", "*", "`id`", "$(id)", "a;b", "{{.Name}}"]))
        XCTAssertEqual(result.stdout, "$HOME * `id` $(id) a;b {{.Name}}\n")
    }

    func testExitCodeAndCwd() async throws {
        let exit = try await run(sh("exit 3"))
        XCTAssertEqual(exit.exitCode, 3)
        XCTAssertFalse(exit.timedOut)
        let directory = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().path
        let cwd = try await run(CommandSpec(argv: ["/bin/pwd"], cwd: directory))
        XCTAssertEqual(URL(fileURLWithPath: cwd.stdout.trimmingCharacters(in: .newlines)).resolvingSymlinksInPath().path, directory)
        let home = try await run(CommandSpec(argv: ["/bin/pwd"], cwd: "~"))
        XCTAssertEqual(home.exitCode, 0)
    }

    func testTimeoutKillsProcessGroup() async throws {
        let marker = FileManager.default.temporaryDirectory.appendingPathComponent("finksafe-exec-test-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: marker) }
        // TERM is ignored by the whole group, so only the SIGKILL after the grace period ends it.
        let started = Date()
        let result = try await run(sh(#"trap '' TERM; (sleep 5; echo late > "$1") & sleep 30"#, [marker]), timeout: 1)
        XCTAssertTrue(result.timedOut)
        XCTAssertNil(result.exitCode)
        XCTAssertLessThan(Date().timeIntervalSince(started), 8)
        try await Task.sleep(nanoseconds: 2_500_000_000)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
    }

    func testOutputIsCapped() async throws {
        let result = try await run(sh("head -c 3000000 /dev/zero | tr '\\000' 'a'; echo done >&2"))
        XCTAssertTrue(result.truncated)
        XCTAssertEqual(result.stdout.utf8.count, CommandRunner.outputCap)
        XCTAssertEqual(result.stderr, "done\n")
        XCTAssertEqual(result.exitCode, 0)
    }

    func testBinaryOutputIsWithheld() async throws {
        let result = try await run(sh(#"printf 'a\000b'"#))
        XCTAssertTrue(result.withheld)
        XCTAssertFalse(result.stdout.contains("a"+"\u{0}"))
    }

    func testScrubberRedactsEchoedSecrets() async throws {
        let result = try await run(sh(#"echo "$S"; printf '%s' "$S" | base64; echo "$K" | sed -n 2p; echo "pass $S" >&2"#,
                                      env: ["S": "{{password}}", "K": "{{key}}"]))
        let base64 = Data(password.utf8).base64EncodedString()
        let keyLine = String(key.split(separator: "\n")[1])
        XCTAssertFalse(result.stdout.contains(password))
        XCTAssertFalse(result.stdout.contains(base64))
        XCTAssertFalse(result.stdout.contains(keyLine))
        XCTAssertFalse(result.stderr.contains(password))
        XCTAssertGreaterThanOrEqual(result.redacted, 4)
    }

    func testErrors() async {
        let missingTool = await failure(CommandSpec(argv: ["finksafe-no-such-tool-xyz"]))
        XCTAssertEqual(missingTool, "tool_missing")
        let missingCwd = await failure(CommandSpec(argv: ["/bin/echo"], cwd: "/nonexistent-finksafe-dir"))
        XCTAssertEqual(missingCwd, "cwd_missing")
        let secretArgument = await failure(CommandSpec(argv: ["/bin/echo", "{{password}}"]))
        XCTAssertEqual(secretArgument, "secret_in_arguments")
        let unknown = await failure(CommandSpec(argv: ["/bin/echo"], env: ["X": "{{nope}}"]))
        XCTAssertEqual(unknown, "unknown_field")
    }
}
#endif
