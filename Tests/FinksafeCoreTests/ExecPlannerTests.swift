import FinksafeCore
import XCTest

/// Command planning (docs/adr/0006): template rules, profile merge, risks, fingerprint.
final class ExecPlannerTests: XCTestCase {
    static let pluginJSON = """
    {
      "id": "db", "name": "DB", "fields": [
        {"key": "host", "type": "text", "required": true},
        {"key": "user", "type": "text"},
        {"key": "password", "type": "secret", "required": true},
        {"key": "otp", "type": "totp"},
        {"key": "key", "type": "secret", "multiline": true},
        {"key": "port", "type": "text", "default": "5432"}
      ]
    }
    """
    let plugin = try! PluginLoader.parse(Data(pluginJSON.utf8), file: "db.json")
    let entry = VaultEntry(id: "db", name: "DB", plugin: "db", values: ["host": "db.local", "password": "Sup3r-Secret-Value-42"], passkeys: [:], created: Date())
    let toolbox: [String: ToolProfile] = [
        "dbtool": ToolProfile(id: "dbtool", name: "DB-Tool", binaries: ["dbtool"], plugins: ["db"],
                              env: ["DBPASSWORD": "{{password}}", "DBHOST": "{{host}}"]),
        "login": ToolProfile(id: "login", name: "Login", binaries: ["docker"], plugins: ["db"], stdin: "{{password}}",
                             persists: "~/.docker/config.json", whenArgs: ["login", "--password-stdin"]),
        "curl": ToolProfile(id: "curl", name: "curl", binaries: ["curl"], plugins: ["other"], files: ["auth": "Authorization: Bearer {{token}}"]),
    ]

    func plan(_ request: ExecRequest) throws -> (spec: CommandSpec, risks: [CommandRisk], profile: ToolProfile?) {
        try CommandPlanner.plan(entry: entry, plugin: plugin, request: request, toolbox: toolbox)
    }

    func code(_ request: ExecRequest) -> String? {
        do {
            _ = try plan(request)
            return nil
        } catch let error as ExecError {
            return error.code
        } catch {
            return "\(error)"
        }
    }

    func riskCodes(_ request: ExecRequest) throws -> [String] { try plan(request).risks.map(\.code) }

    func testSecretInArgumentsIsRejected() {
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool", "--password={{password}}"])), "secret_in_arguments")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool", "{{ otp }}"])), "secret_in_arguments")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], cwd: "/tmp/{{password}}")), "secret_in_arguments")
        XCTAssertNil(code(ExecRequest(argv: ["dbtool", "-h", "{{host}}"], env: ["X": "{{password}}"], stdin: "{{otp}}")))
    }

    func testUnknownFieldsAndFiles() {
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], env: ["X": "{{nope}}"])), "unknown_field")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool", "{{files.k}}"])), "unknown_field")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], files: ["k": "{{files.j}}"])), "invalid_request")
        // Format strings of docker/kubectl stay literal.
        XCTAssertNil(code(ExecRequest(argv: ["dbtool", "--format", "{{.Name}} {{json .}}"])))
    }

    func testInvalidRequests() {
        XCTAssertEqual(code(ExecRequest(argv: [])), "invalid_request")
        XCTAssertEqual(code(ExecRequest(argv: ["{{host}}"])), "invalid_request")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], timeout: 0)), "invalid_request")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], timeout: 601)), "invalid_request")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], cwd: "relative")), "invalid_request")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], env: ["A-B": "x"])), "invalid_request")
        XCTAssertEqual(code(ExecRequest(argv: ["dbtool"], stdin: "{{password}}", input: "data")), "invalid_request")
        XCTAssertEqual(code(ExecRequest(tool: "nope", argv: ["dbtool"])), "invalid_request")
        XCTAssertEqual(code(ExecRequest(tool: "dbtool", argv: ["sh", "-c", "env"])), "invalid_request")
    }

    func testProfileMergesByArgv0AndTool() throws {
        let byPath = try plan(ExecRequest(argv: ["/usr/local/bin/dbtool", "-c", "select 1"], env: ["DBHOST": "other"]))
        XCTAssertEqual(byPath.profile?.id, "dbtool")
        XCTAssertEqual(byPath.spec.tool, "dbtool")
        XCTAssertEqual(byPath.spec.env, ["DBPASSWORD": "{{password}}", "DBHOST": "other"])
        XCTAssertEqual(byPath.risks, [])

        let explicit = try plan(ExecRequest(tool: "dbtool", argv: ["dbtool"]))
        XCTAssertEqual(explicit.spec.env["DBPASSWORD"], "{{password}}")

        // when_args: only `docker login --password-stdin` gets the password on stdin.
        let other = try plan(ExecRequest(argv: ["docker", "run", "-i", "alpine"]))
        XCTAssertNil(other.spec.stdin)
        XCTAssertEqual(other.risks, [])
        let login = try plan(ExecRequest(argv: ["docker", "login", "--username", "u", "--password-stdin", "reg"]))
        XCTAssertEqual(login.spec.stdin, "{{password}}")
        XCTAssertEqual(login.risks.map(\.code), ["persists"])
        XCTAssertTrue(login.risks[0].text.contains("~/.docker/config.json"))
    }

    func testRisks() throws {
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["sh", "-c", "dbtool"], env: ["P": "{{password}}"])), ["shell", "unknown_tool"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["/usr/bin/python3.12", "x.py"])), ["shell", "unknown_tool"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["cat", "{{files.k}}"], files: ["k": "{{password}}"])), ["reader", "unknown_tool"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["cat", "/etc/hosts"])), ["unknown_tool"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["sshpass", "-e", "cat"], env: ["SSHPASS": "{{password}}"])), ["reader", "unknown_tool"])
        // curl's profile does not fit this entry → the agent decides where the token goes.
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["curl", "-H", "@{{files.a}}", "https://x"], files: ["a": "Authorization: {{password}}"])),
                       ["network", "custom_injection"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["wget", "https://x"])), ["network", "unknown_tool"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["mystery"])), ["unknown_tool"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["dbtool"], env: ["OTHER": "{{password}}"])), ["custom_injection"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["dbtool"], env: ["DBPASSWORD": "{{password}}"])), [])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["dbtool"], env: ["LD_PRELOAD": "/tmp/x.so"])), ["shell"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["dbtool"], env: ["PATH": "/tmp"])), ["shell"])
        XCTAssertEqual(try riskCodes(ExecRequest(argv: ["CAT", "{{files.k}}"], files: ["k": "{{password}}"])), ["reader", "unknown_tool"])
    }

    func testDisplay() throws {
        let spec = try plan(ExecRequest(argv: ["dbtool", "-h", "{{host}}", "-p", "{{port}}", "-U", "{{user}}", "{{files.k}}"], files: ["k": "{{password}}"])).spec
        XCTAssertEqual(CommandPlanner.display(spec, entry: entry, plugin: plugin), ["dbtool", "-h", "db.local", "-p", "5432", "-U", "", "‹Datei k›"])
    }

    func testFingerprintIsStableAcrossKeyOrder() throws {
        let one = #"{"argv":["a","b"],"env":{"A":"1","B":"2","Ü":"ä"},"files":{"x":"{{password}}","y":"2"},"tool":"t","fingerprint":"bogus"}"#
        let two = #"{"tool":"t","files":{"y":"2","x":"{{password}}"},"env":{"Ü":"ä","B":"2","A":"1"},"argv":["a","b"]}"#
        let first = try JSONDecoder().decode(CommandSpec.self, from: Data(one.utf8))
        let second = try JSONDecoder().decode(CommandSpec.self, from: Data(two.utf8))
        XCTAssertEqual(first.fingerprint, second.fingerprint)
        XCTAssertEqual(first.fingerprint.count, 64)
        XCTAssertNotEqual(first.fingerprint, "bogus")
        XCTAssertEqual(first, CommandSpec(tool: "t", argv: ["a", "b"], env: ["B": "2", "A": "1", "Ü": "ä"], files: ["y": "2", "x": "{{password}}"]))

        var changed = first
        changed.argv.append("c")
        XCTAssertNotEqual(changed.fingerprint, first.fingerprint)
        changed.argv.removeLast()
        XCTAssertEqual(changed.fingerprint, first.fingerprint)
        XCTAssertNotEqual(CommandSpec(argv: ["a"], stdin: "").fingerprint, CommandSpec(argv: ["a"]).fingerprint)

        let roundTrip = try JSONDecoder().decode(CommandSpec.self, from: JSONEncoder().encode(first))
        XCTAssertEqual(roundTrip, first)
    }

    func testEntryCommandsAreBackwardCompatible() throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let plain = try encoder.encode(entry)
        XCTAssertFalse(String(decoding: plain, as: UTF8.self).contains("commands"))
        XCTAssertEqual(try decoder.decode(VaultEntry.self, from: plain).commands, [])

        var remembered = entry
        let spec = CommandSpec(tool: "dbtool", argv: ["dbtool"], env: ["DBPASSWORD": "{{password}}"])
        remembered.commands = [RememberedCommand(id: spec.fingerprint, spec: spec, created: Date(timeIntervalSince1970: 1_700_000_000), uses: 2)]
        let decoded = try decoder.decode(VaultEntry.self, from: encoder.encode(remembered))
        XCTAssertEqual(decoded.commands, remembered.commands)
        XCTAssertEqual(decoded.command(spec.fingerprint)?.uses, 2)
    }

    func testRequestFromJSON() throws {
        let json = JSON(data: Data(#"{"op":"exec","entry":"db","tool":"dbtool","argv":["dbtool","-c","x"],"env":{"A":"1"},"stdin":null,"timeout_seconds":30}"#.utf8))!
        let request = try ExecRequest(json: json)
        XCTAssertEqual(request, ExecRequest(tool: "dbtool", argv: ["dbtool", "-c", "x"], env: ["A": "1"], timeout: 30))
        XCTAssertThrowsError(try ExecRequest(json: JSON(data: Data(#"{"argv":"dbtool"}"#.utf8))!))
    }

    func testPluginsWithoutHTTP() async throws {
        XCTAssertFalse(plugin.hasHTTP)
        XCTAssertTrue(plugin.summary["base"] is NSNull)
        XCTAssertEqual(plugin.summary["has_check"] as? Bool, false)
        XCTAssertThrowsError(try PluginLoader.parse(Data(#"{"id":"x","name":"x","fields":[],"allow":["/**"]}"#.utf8), file: "x.json"))
        XCTAssertThrowsError(try PluginLoader.parse(Data(#"{"id":"x","name":"x","fields":[{"key":"u","type":"url","multiline":true}]}"#.utf8), file: "x.json"))
        let engine = PluginEngine(plugins: ["db": plugin], vault: Vault(store: MemoryStore()), transport: HardenedHTTP(timeout: 1))
        let result = await engine.check(entry)
        XCTAssertEqual(result, .notSupported)
        let reply = await engine.request(entry, RoutedRequest(method: "GET", path: "/"))
        XCTAssertEqual(reply["status"], .string("not_supported"))
    }
}
