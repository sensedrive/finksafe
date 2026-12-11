// finksafe-plugin-test: runs every plugin's scripted test scenarios without network.
//   finksafe-plugin-test [plugins-dir …]   (default: plugins)
// Each plugin <id>.json needs tests/<id>.test.json. See README "Plugins entwickeln".
import FinksafeCore
import Foundation

struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

/// Plays back expected requests and canned responses in order.
final class ScriptedTransport: HTTPTransport, @unchecked Sendable {
    private let mutex = NSLock()
    private var exchanges: [JSON]
    private(set) var problems: [String] = []

    init(_ exchanges: [JSON]) { self.exchanges = exchanges }

    var unused: Int { mutex.withLock { exchanges.count } }
    var errors: [String] { mutex.withLock { problems } }

    func send(_ request: URLRequest) async throws -> HTTPResponse {
        let method = request.httpMethod ?? "GET"
        let url = request.url?.absoluteString ?? ""
        guard let exchange = mutex.withLock({ exchanges.isEmpty ? nil : exchanges.removeFirst() }) else {
            record("unexpected request \(method) \(url)")
            throw URLError(.cannotConnectToHost)
        }
        let expect = exchange["expect"] ?? .object([:])
        if case .string(let expected)? = expect["method"], expected.uppercased() != method { record("expected method \(expected), got \(method) \(url)") }
        if case .string(let expected)? = expect["url"], expected != url { record("expected url \(expected), got \(url)") }
        if case .object(let headers)? = expect["headers"] {
            for (name, value) in headers where request.value(forHTTPHeaderField: name) != value.text {
                record("\(url): header \(name) expected \"\(value.text)\", got \"\(request.value(forHTTPHeaderField: name) ?? "-")\"")
            }
        }
        if let expected = expect["json"] {
            let actual = request.httpBody.flatMap { JSON(data: $0) } ?? .null
            if !jsonSubset(expected, of: actual) { record("\(url): body \(String(decoding: actual.data(), as: UTF8.self)) does not contain \(String(decoding: expected.data(), as: UTF8.self))") }
        }
        if case .object(let form)? = expect["form"] {
            let pairs = String(decoding: request.httpBody ?? Data(), as: UTF8.self).split(separator: "&").map { part -> (String, String) in
                let pieces = part.split(separator: "=", maxSplits: 1).map { String($0).removingPercentEncoding ?? String($0) }
                return (pieces[0], pieces.count > 1 ? pieces[1] : "")
            }
            let actual = Dictionary(pairs, uniquingKeysWith: { first, _ in first })
            for (key, value) in form where actual[key] != value.text { record("\(url): form field \(key) expected \"\(value.text)\", got \"\(actual[key] ?? "-")\"") }
        }

        let respond = exchange["respond"] ?? .object([:])
        let status: Int = if case .number(let value)? = respond["status"] { Int(value) } else { 200 }
        var headers: [String: String] = [:]
        if case .object(let values)? = respond["headers"] { values.forEach { headers[$0.key] = $0.value.text } }
        var body = Data()
        if let json = respond["json"] {
            body = json.data()
            headers["Content-Type"] = headers["Content-Type"] ?? "application/json"
        } else if case .string(let text)? = respond["text"] {
            body = Data(text.utf8)
            headers["Content-Type"] = headers["Content-Type"] ?? "text/html; charset=utf-8"
        }
        var cookies: [(name: String, value: String)] = []
        if case .object(let values)? = respond["set_cookies"] { cookies = values.sorted { $0.key < $1.key }.map { ($0.key, $0.value.text) } }
        return HTTPResponse(status: status, headers: headers, cookies: cookies, body: body)
    }

    private func record(_ problem: String) { mutex.withLock { problems.append(problem) } }
}

/// Objects: every expected key present with a matching value; everything else: equal.
func jsonSubset(_ expected: JSON, of actual: JSON) -> Bool {
    switch (expected, actual) {
    case (.object(let want), .object(let have)):
        return want.allSatisfy { key, value in have[key].map { jsonSubset(value, of: $0) } ?? false }
    default:
        return expected == actual
    }
}

func runScenario(_ scenario: JSON, plugin: Plugin, plugins: [String: Plugin]) async throws {
    guard case .object(let entryValues)? = scenario["entry"] else { throw Failure("scenario without entry") }
    var values: [String: String] = [:]
    for (key, value) in entryValues {
        guard let field = plugin.field(key) else { throw Failure("entry field \(key) not in plugin") }
        if field.type == .totp {
            guard let totp = TOTP.parse(value.text) else { throw Failure("invalid totp for \(key)") }
            values[key] = totp.uri
        } else {
            values[key] = value.text
        }
    }
    let entry = VaultEntry(id: "test", name: "Test", plugin: plugin.id, values: values, passkeys: [:], created: Date())
    let vault = Vault(store: MemoryStore())
    try vault.mutate { $0.entries = [entry] }

    let exchanges: [JSON] = if case .array(let list)? = scenario["exchanges"] { list } else { [] }
    let transport = ScriptedTransport(exchanges)
    let fixedNow: Date? = if case .number(let seconds)? = scenario["now"] { Date(timeIntervalSince1970: seconds) } else { nil }
    let engine = PluginEngine(plugins: plugins, vault: vault, transport: transport, now: { fixedNow ?? Date() })

    var outputs: [String] = []
    guard case .array(let actions)? = scenario["actions"] else { throw Failure("scenario without actions") }
    for action in actions {
        if case .string(let expected)? = action["check"] {
            let result = await engine.check(entry).rawValue
            outputs.append(result)
            if result != expected { throw Failure("check: expected \(expected), got \(result)") }
        } else if let raw = action["request"] {
            guard let request = RoutedRequest(json: raw) else {
                if case .string("invalid_request")? = action["expect_result"] { continue }
                throw Failure("invalid request in test: \(raw.text)")
            }
            let reply = await engine.request(entry, request)
            outputs.append(reply.text)
            if case .number(let expected)? = action["expect_status"], reply["http_status"] != .number(expected) {
                throw Failure("request \(request.method) \(request.path): expected HTTP \(Int(expected)), got \(reply.text.prefix(300))")
            }
            if case .string(let expected)? = action["expect_result"], reply["status"] != .string(expected) {
                throw Failure("request \(request.method) \(request.path): expected \(expected), got \(reply.text.prefix(300))")
            }
            if let expected = action["expect_body"], let body = reply["body"], !jsonSubset(expected, of: body) {
                throw Failure("request \(request.method) \(request.path): body \(body.text.prefix(400)) does not contain \(expected.text)")
            }
        } else {
            throw Failure("unknown action \(action.text)")
        }
    }
    if let problem = transport.errors.first { throw Failure(problem) }
    if transport.unused > 0 { throw Failure("\(transport.unused) expected request(s) never sent") }

    var secrets = plugin.fields.filter { $0.type.isSecret }.compactMap { entryValues[$0.key]?.text }
    if case .array(let extra)? = scenario["secrets"] { secrets += extra.map(\.text) }
    let visible = outputs.joined(separator: "\n")
    for secret in secrets where !secret.isEmpty && visible.contains(secret) {
        throw Failure("secret \"\(secret.prefix(4))…\" visible to the agent")
    }
}

let directories = CommandLine.arguments.dropFirst().map { URL(fileURLWithPath: $0, isDirectory: true) }
let targets = directories.isEmpty ? [URL(fileURLWithPath: "plugins", isDirectory: true)] : Array(directories)
var failures = 0
var passed = 0

for directory in targets {
    let plugins: [String: Plugin]
    do {
        plugins = try PluginLoader.load(directories: [directory])
    } catch {
        print("FAIL  \(directory.path): \(error)")
        failures += 1
        continue
    }
    for plugin in plugins.values.sorted(by: { $0.id < $1.id }) {
        let testFile = directory.appendingPathComponent("tests/\(plugin.id).test.json")
        guard let data = try? Data(contentsOf: testFile), let test = JSON(data: data), case .array(let scenarios)? = test["scenarios"], !scenarios.isEmpty else {
            print("FAIL  \(plugin.id): no tests (\(testFile.path))")
            failures += 1
            continue
        }
        for scenario in scenarios {
            let name = scenario["name"]?.text ?? "scenario"
            do {
                try await runScenario(scenario, plugin: plugin, plugins: plugins)
                print("PASS  \(plugin.id): \(name)")
                passed += 1
            } catch {
                print("FAIL  \(plugin.id): \(name) – \(error)")
                failures += 1
            }
        }
    }
}
print("\(passed) bestanden, \(failures) fehlgeschlagen")
exit(failures == 0 ? 0 : 1)
