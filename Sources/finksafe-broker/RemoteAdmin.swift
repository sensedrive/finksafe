// Setting up the Fernfreigabe from a terminal (finksafe-cli) when nobody is at the Mac for Touch ID.
// Every change needs the macOS login password of this user: an agent with a shell on the Mac does not know it,
// and whoever knows it can already open the login keychain. Three wrong passwords lock this path until restart.
// Linux has no password gate: finksafe-cli reaches the same actions over the admin socket (Unix group, ADR 0005).
import FinksafeCore
import Foundation
#if os(macOS)
import OpenDirectory
#endif

final class AdminGate: @unchecked Sendable {
    static let maxFailures = 3
    private let mutex = NSLock()
    private var failures = 0

    var blocked: Bool { mutex.withLock { failures >= Self.maxFailures } }

    /// Remaining attempts after this failure.
    func fail() -> Int { mutex.withLock { failures += 1; return max(0, Self.maxFailures - failures) } }

    func succeed() { mutex.withLock { failures = 0 } }
}

let adminGate = AdminGate()
/// Test profile only: a fixed password instead of the macOS account (e2e cannot know the real one).
let testAdminPassword: String? = profile.allowsVaultDeletion ? option("--admin-password") : nil

#if os(macOS)
func verifyLoginPassword(_ password: String) -> Bool {
    if let testAdminPassword { return password == testAdminPassword }
    guard !password.isEmpty, password.count <= 1024,
          let node = try? ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeLocalNodes)),
          let record = try? node.record(withRecordType: kODRecordTypeUsers, name: NSUserName(), attributes: nil)
    else { return false }
    return (try? record.verifyPassword(password)) != nil
}
#endif

let remoteAdminActions: Set<String> = [
    "status", "setup", "enroll", "test_push", "delete_passkey", "disable", "pair", "apns", "delete_device",
    "sync_status", "sync_create", "sync_join", "sync_approve", "sync_remove", "sync_leave", "sync_now",
    "command_list", "command_forget", "audit", "notaus_status",
]
let readOnlyAdminActions: Set<String> = ["status", "sync_status", "command_list", "audit", "notaus_status"]

/// Request-channel op `remote_admin` (see README „Fernfreigabe per Terminal“).
func remoteAdmin(_ request: JSON, record: (VaultEntry?, String?, String) -> Void) async -> JSON {
    guard case .string(let action)? = request["action"], remoteAdminActions.contains(action) else {
        record(nil, "unbekannte Aktion", "invalid_request")
        return statusReply("invalid_request")
    }
    #if os(macOS)
    // Read-only queries need no password: nothing secret, and the audit file is readable by the user anyway.
    if !readOnlyAdminActions.contains(action) {
        guard !adminGate.blocked else {
            record(nil, action, "blocked")
            return statusReply("blocked")
        }
        guard case .string(let password)? = request["password"], verifyLoginPassword(password) else {
            let left = adminGate.fail()
            try? await Task.sleep(for: .seconds(1))
            logLine("finksafe-broker", "remote_admin: wrong password (\(left) attempts left)")
            record(nil, action, "denied")
            return .object(["status": .string("denied"), "attempts_left": .number(Double(left))])
        }
        adminGate.succeed()
    }
    return await remoteAdminAction(action, request, actor: appActor, record: record)
    #else
    // Linux: the request channel belongs to agents; finksafe-cli uses the admin socket.
    record(nil, action, "invalid_request")
    return statusReply("invalid_request")
    #endif
}

/// A `remote_admin` action behind its gate: the login password (macOS) or the admin socket peer check (Linux).
func remoteAdminAction(_ action: String, _ request: JSON, actor: JSON, record: (VaultEntry?, String?, String) -> Void) async -> JSON {
    if action == "sync_status" {
        // Names, fingerprints, folder – no keys.
        record(nil, "sync_status", "ok")
        return .object(["status": .string("ok"), "sync": syncStatusJSON()])
    }

    if action == "notaus_status" {
        // State and instances only; triggering and lifting are not terminal actions on the Mac.
        record(nil, action, "ok")
        return .object(["status": .string("ok"), "notaus": emergencyJSON()])
    }

    if action == "command_list" {
        guard case .string(let reference)? = request["entry"], let entry = vault.snapshot().entry(reference) else {
            record(nil, action, "unknown_entry")
            return statusReply("unknown_entry")
        }
        record(entry, action, "ok")
        return .object(["status": .string("ok"), "entry": .string(entry.id), "entry_name": .string(entry.name), "commands": rememberedJSON(entry)])
    }

    if action == "audit" {
        let limit: Int = if case .number(let value)? = request["limit"], value.isFinite { Int(min(max(value, 1), 1000)) } else { 50 }
        let actions: Set<String>? = if case .array(let items)? = request["actions"] {
            Set(items.compactMap { if case .string(let value) = $0 { value } else { nil } })
        } else { nil }
        let page = audit.page(limit: limit, beforeSeq: nil, entry: nil, agent: nil, actions: actions)
        record(nil, action, "ok")
        return .object([
            "status": .string("ok"), "integrity": .string(page.integrity.rawValue), "total": .number(Double(page.total)),
            "records": .array(page.records),
        ])
    }

    if action == "status" {
        // Nothing secret: no topic, no token.
        let settings = vault.snapshot().remote
        record(nil, "status", "ok")
        return .object([
            "status": .string("ok"), "configured": .bool(settings != nil),
            "host": settings.map { .string($0.host) } ?? .null, "origin": settings.map { .string($0.origin) } ?? .null,
            "passkeys": .array((settings?.credentials ?? []).map {
                .object(["id": .string($0.id), "name": .string($0.name), "created": .string(iso.string(from: $0.created))])
            }),
            "devices": .array((settings?.devices ?? []).map {
                .object([
                    "id": .string($0.id), "name": .string($0.name), "push": .bool($0.apnsToken != nil),
                    "last_seen": $0.lastSeen.map { .string(iso.string(from: $0)) } ?? .null,
                ])
            }),
            "apns": .bool(settings?.apns != nil),
            "pending_requests": .number(Double(desk.pending().count)), "admin_blocked": .bool(adminGate.blocked),
        ])
    }

    func run(_ op: String, _ params: [String: JSON] = [:]) -> JSON {
        var object = params
        object["op"] = .string(op)
        return handle(.object(object), actor: actor)
    }
    func outcome(_ reply: JSON, _ extra: (JSON) -> [String: JSON] = { _ in [:] }) -> JSON {
        if case .bool(false)? = reply["ok"] {
            let code = reply["error"]?.text ?? "error"
            record(nil, action, code)
            var object: [String: JSON] = ["status": .string(code)]
            if let detail = reply["detail"] { object["detail"] = detail }
            return .object(object)
        }
        record(nil, action, "ok")
        return .object(extra(reply).merging(["status": .string("ok")]) { _, new in new })
    }
    func remoteSummary() -> [String: JSON] {
        guard let settings = vault.snapshot().remote else { return [:] }
        return [
            "host": .string(settings.host), "origin": .string(settings.origin), "ntfy_server": .string(settings.ntfyServer),
            "ntfy_topic": .string(settings.ntfyTopic), "ntfy_token_set": .bool(!(settings.ntfyToken ?? "").isEmpty),
            "passkeys": .number(Double(settings.credentials.count)), "approval_port": .number(Double(profile.approvalPort)),
        ]
    }

    switch action {
    case "setup":
        let current = vault.snapshot().remote
        func field(_ key: String) -> JSON? { if case .string(let value)? = request[key], !value.isEmpty { .string(value) } else { nil } }
        var params: [String: JSON] = [
            "host": field("host") ?? current.map { .string($0.host) } ?? .string(""),
            "port": request["port"] ?? .number(Double(current?.port ?? RemoteSettings.defaultPort)),
            "ntfy_server": field("ntfy_server") ?? .string(current?.ntfyServer ?? RemoteSettings.defaultNtfyServer),
            "ntfy_topic": field("ntfy_topic") ?? .string(current?.ntfyTopic ?? RemoteSettings.randomTopic()),
        ]
        if let token = request["ntfy_token"] { params["ntfy_token"] = token }   // string = set, null = clear, absent = keep
        return outcome(run("remote_save", params)) { _ in remoteSummary() }

    case "enroll":
        return outcome(run("remote_enroll")) { reply in
            ["enroll_url": reply["enroll_url"] ?? .null, "expires_in": reply["expires_in"] ?? .null]
        }

    case "test_push":
        // Awaited here: handleRemote would block a cooperative thread (`blocking`) on this async path.
        guard let settings = vault.snapshot().remote else { return outcome(failure("not_configured")) }
        let problem = await testPush(settings)
        return outcome(problem.map { .object(["ok": .bool(false), "error": .string("push_failed"), "detail": .string($0)]) } ?? .object(["ok": .bool(true)]))

    case "pair":
        return outcome(run("remote_pair")) { reply in
            ["pair_url": reply["pair_url"] ?? .null, "expires_in": reply["expires_in"] ?? .null]
        }

    case "apns":
        var params: [String: JSON] = [:]
        for key in ["team_id", "key_id", "private_key", "topic"] { if let value = request[key] { params[key] = value } }
        return outcome(run("remote_apns_save", params))

    case "delete_device":
        guard case .string(let id)? = request["id"] else { return statusReply("invalid_request") }
        return outcome(run("remote_device_delete", ["id": .string(id)])) { _ in remoteSummary() }

    case "delete_passkey":
        guard case .string(let id)? = request["id"] else { return statusReply("invalid_request") }
        return outcome(run("remote_credential_delete", ["id": .string(id)])) { _ in remoteSummary() }

    case "sync_create", "sync_join", "sync_approve", "sync_remove", "sync_leave", "sync_now":
        // Sync file IO runs synchronously on the control path; fine for these rare, human-triggered actions.
        var params: [String: JSON] = [:]
        for key in ["folder", "name", "member"] { if let value = request[key] { params[key] = value } }
        return outcome(run(action, params)) { reply in
            ["sync": reply["sync"] ?? .null, "fingerprint": reply["fingerprint"] ?? .null]
        }

    case "command_forget":
        guard case .string(let entry)? = request["entry"], case .string(let command)? = request["command"] else {
            return statusReply("invalid_request")
        }
        return outcome(run("command_forget", ["entry": .string(entry), "command": .string(command)]))

    default: // disable
        return outcome(run("remote_disable"))
    }
}
