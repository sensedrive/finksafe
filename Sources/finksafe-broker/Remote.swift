// Fernfreigabe: agents ask for entries (request_access), the user approves with a passkey on the approval page
// (served by ApprovalServer, reached through `tailscale serve`) or with Touch ID in the app.
import FinksafeCore
import Foundation

let desk = ApprovalDesk(clock: SystemContinuousClock())
let pushTransport = HardenedHTTP(timeout: 10)
#if os(Linux)
/// finksafe-cli approves on the admin socket (Linux); on macOS approvals come from passkeys, iPhones or Touch ID.
let approvalsByCLI = true
#else
let approvalsByCLI = false
#endif

enum Approver {
    case passkey(String)   // credential name
    case device(String)    // paired iPhone (approval key, Face ID)
    case page              // denial on the approval page (saying no needs no passkey)
    case app
    case cli(String)       // finksafe-cli user on the admin socket (Linux)

    var actor: JSON {
        switch self {
        case .passkey(let name): .object(["kind": .string("app"), "name": .string("Fernfreigabe (Passkey „\(name)“)")])
        case .device(let name): .object(["kind": .string("app"), "name": .string("iPhone „\(name)“")])
        case .page: .object(["kind": .string("app"), "name": .string("Fernfreigabe (Seite)")])
        case .app: appActor
        case .cli(let user): .object(["kind": .string("cli"), "name": .string(user)])
        }
    }

    var grantSource: String {
        switch self {
        case .passkey(let name): "Fernfreigabe (Passkey „\(name)“)"
        case .device(let name): "iPhone „\(name)“"
        case .page: "Fernfreigabe"
        case .app: "Touch ID (Anfrage)"
        case .cli(let user): "finksafe-cli (\(user))"
        }
    }
}

func entryNames(_ ids: [String]) -> [String] {
    let entries = vault.snapshot().entries
    return ids.map { id in entries.first { $0.id == id }?.name ?? id }
}

func minutes(_ request: ApprovalDesk.Request) -> Int { Int((request.seconds / 60).rounded()) }

func agentName(_ request: ApprovalDesk.Request) -> String { request.agent["name"]?.text ?? "Agent" }

func requestSummary(_ request: ApprovalDesk.Request) -> String {
    request.isCommand ? commandSummary(request) : "\(entryNames(request.entries).joined(separator: ", ")) · \(minutes(request)) min"
}

// MARK: request channel

func accessReply(_ request: ApprovalDesk.Request) -> JSON {
    var object: [String: JSON] = [
        "status": .string(request.state.rawValue), "request_id": .string(request.id),
        "entries": .array(entryNames(request.entries).map { .string($0) }), "minutes": .number(Double(minutes(request))),
    ]
    if request.state == .pending {
        object["expires_in"] = .number(max(0, (request.expiresAt - SystemContinuousClock().now()).rounded(.up)))
    }
    return .object(object)
}

func requestAccess(_ request: JSON, actor: JSON, record: (VaultEntry?, String?, String) -> Void) async -> JSON {
    let wait: Double = if case .number(let value)? = request["wait_seconds"], value.isFinite { min(max(value, 0), 120) } else { 60 }
    // Not-Aus: no request, no push.
    if let refused = refuseDuringEmergency(record: record) { return refused }

    if case .string(let id)? = request["request_id"] {
        guard desk.request(id) != nil, await desk.wait(id, timeout: wait) != nil, let current = desk.request(id) else {
            record(nil, "unbekannte Anfrage", "invalid_request")
            return statusReply("invalid_request")
        }
        if let refused = refuseDuringEmergency(record: record) { return refused }
        return accessReply(current)
    }

    let data = vault.snapshot()
    let settings = data.remote
    // On Linux finksafe-cli (admin socket) can always approve; elsewhere a passkey or a paired iPhone is needed.
    let approvable = approvalsByCLI || settings.map { !$0.credentials.isEmpty || !$0.devices.isEmpty } ?? false
    guard approvable else {
        record(nil, nil, "not_configured")
        return statusReply("not_configured")
    }
    guard case .array(let items)? = request["entries"], (1...20).contains(items.count) else {
        record(nil, "keine Einträge", "invalid_request")
        return statusReply("invalid_request")
    }
    var ids: [String] = []
    var unknown: [JSON] = []
    for item in items {
        if case .string(let reference) = item, let entry = data.entry(reference) {
            if !ids.contains(entry.id) { ids.append(entry.id) }
        } else {
            unknown.append(.string(String(item.text.prefix(80))))
        }
    }
    guard unknown.isEmpty else {
        record(nil, "unbekannte Einträge", "invalid_request")
        return .object(["status": .string("invalid_request"), "unknown_entries": .array(unknown)])
    }
    let minutes: Double = if case .number(let value)? = request["minutes"], value.isFinite { value.rounded() } else { 60 }
    guard (1...60).contains(minutes) else {
        record(nil, "ungültige Dauer", "invalid_request")
        return statusReply("invalid_request")
    }
    let reason: String = if case .string(let text)? = request["reason"] { text } else { "" }
    let names = entryNames(ids)
    let detail = "\(names.joined(separator: ", ")) · \(Int(minutes)) min"

    // Nothing to ask if everything is open already.
    let remaining = ids.map { id -> Double? in if case .granted(let seconds) = grants.access(id) { seconds } else { nil } }
    if remaining.allSatisfy({ $0 != nil }) {
        record(nil, detail, "approved")
        return .object([
            "status": .string("approved"), "entries": .array(names.map { .string($0) }),
            "remaining": .number((remaining.compactMap { $0 }.min() ?? 0).rounded(.up)),
        ])
    }

    guard let opened = desk.open(entries: ids, seconds: minutes * 60, reason: reason, agent: actor) else {
        record(nil, detail, "too_many_requests")
        return statusReply("too_many_requests")
    }
    record(nil, detail, "pending")
    lastActivity.record("Freigabe angefragt von \(agentName(opened)) (\(ids.count) Einträge)")
    logLine("finksafe-broker", "access request \(opened.id.prefix(6))… for \(ids.count) entries")
    if let settings { Task { await pushRequest(opened, settings: settings) } }

    _ = await desk.wait(opened.id, timeout: wait)
    // Denied by a Not-Aus while waiting.
    if let refused = refuseDuringEmergency(detail, record: record) { return refused }
    return accessReply(desk.request(opened.id) ?? opened)
}

// MARK: approval (shared by the approval page and the app)

struct ApprovalError: Error {
    let code: String
}

/// `seconds` overrides the duration the agent asked for (finksafe-cli approve --minutes). `remember` keeps an approved
/// command on its entry (command requests only).
func approveRequest(_ id: String, by approver: Approver, seconds: Double? = nil, remember: Bool = false,
                    started: Date = Date()) -> Result<ApprovalDesk.Request, ApprovalError> {
    guard let pending = desk.request(id) else { return .failure(ApprovalError(code: "not_pending")) }
    // Not-Aus: nobody approves, not even a human (lifting needs the same Touch ID, Face ID or admin). Checked before the
    // state: triggering it denied every open request, and the refusal must say why. Commands: #14.
    if !pending.isCommand, vault.emergencyActive {
        audit.append(actor: approver.actor, action: "approve_request", entry: nil, detail: "\(agentName(pending)): \(requestSummary(pending))",
                     result: DenyReason.emergencyStop.rawValue, durationMs: milliseconds(since: started))
        return .failure(ApprovalError(code: DenyReason.emergencyStop.rawValue))
    }
    guard pending.state == .pending else { return .failure(ApprovalError(code: "not_pending")) }
    if pending.isCommand { return approveCommand(pending, by: approver, remember: remember, started: started) }
    let known = Set(vault.snapshot().entries.map(\.id))
    let scope = Set(pending.entries).intersection(known)
    guard !scope.isEmpty else {
        _ = desk.resolve(id, as: .denied)
        audit.append(actor: approver.actor, action: "approve_request", entry: nil, detail: "\(agentName(pending)): Einträge gelöscht",
                     result: "unknown_entry", durationMs: milliseconds(since: started))
        return .failure(ApprovalError(code: "unknown_entry"))
    }
    guard let resolved = desk.resolve(id, as: .approved) else { return .failure(ApprovalError(code: "not_pending")) }
    let duration = seconds ?? resolved.seconds
    grants.grant(entries: scope, duration: duration, source: approver.grantSource)
    lastActivity.record("Freigegeben: \(agentName(resolved)) (\(scope.count) Einträge)")
    logLine("finksafe-broker", "access request \(id.prefix(6))… approved (\(approver.grantSource))")
    let summary = seconds == nil ? requestSummary(resolved) : "\(entryNames(resolved.entries).joined(separator: ", ")) · \(Int(duration / 60)) min"
    audit.append(actor: approver.actor, action: "approve_request", entry: nil, detail: "\(agentName(resolved)): \(summary)",
                 result: "approved", durationMs: milliseconds(since: started))
    return .success(resolved)
}

func denyRequest(_ id: String, by approver: Approver, started: Date = Date()) -> Result<ApprovalDesk.Request, ApprovalError> {
    guard let resolved = desk.resolve(id, as: .denied) else { return .failure(ApprovalError(code: "not_pending")) }
    lastActivity.record("Abgelehnt: \(agentName(resolved))")
    logLine("finksafe-broker", "access request \(id.prefix(6))… denied")
    audit.append(actor: approver.actor, action: "deny_request", entry: nil, detail: "\(agentName(resolved)): \(requestSummary(resolved))",
                 result: "denied", durationMs: milliseconds(since: started))
    return .success(resolved)
}

func expireRequests() {
    for request in desk.tick() {
        if request.isCommand { _ = commandPlans.take(request.id) }
        audit.append(actor: appActor, action: "request_expired", entry: nil, detail: "\(agentName(request)): \(requestSummary(request))",
                     result: "expired", durationMs: nil)
    }
}

// MARK: ntfy

/// Sends a push; nil on success, else a short reason. No entry names or agent reasons leave the Mac.
func sendPush(_ settings: RemoteSettings, title: String, message: String, link: String?) async -> String? {
    guard let url = URL(string: settings.ntfyServer) else { return "invalid server" }
    var body: [String: JSON] = [
        "topic": .string(settings.ntfyTopic), "title": .string(title), "message": .string(message),
        "tags": .array([.string("key")]), "priority": .number(4),
    ]
    if let link {
        body["click"] = .string(link)
        body["actions"] = .array([.object(["action": .string("view"), "label": .string("Prüfen"), "url": .string(link)])])
    }
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    if let token = settings.ntfyToken, !token.isEmpty { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
    request.httpBody = JSON.object(body).data()
    do {
        let response = try await pushTransport.send(request)
        return (200..<300).contains(response.status) ? nil : "HTTP \(response.status)"
    } catch {
        return "nicht erreichbar"
    }
}

func pushRequest(_ request: ApprovalDesk.Request, settings: RemoteSettings) async {
    let count = request.entries.count
    let message = request.isCommand
        ? "\(agentName(request)) möchte einen Befehl ausführen."
        : "\(agentName(request)) möchte \(count == 1 ? "1 Eintrag" : "\(count) Einträge") für \(minutes(request)) Minuten."
    let title = request.isCommand ? "Finksafe: Befehl angefragt" : "Finksafe: Freigabe angefragt"
    if !settings.ntfyTopic.isEmpty,
       let problem = await sendPush(settings, title: title, message: message, link: "\(settings.origin)/r/\(request.id)") {
        logLine("finksafe-broker", "push failed: \(problem)")
    }
    let payload = request.isCommand
        ? APNs.commandPayload(requestID: request.id, agent: agentName(request))
        : APNs.requestPayload(requestID: request.id, agent: agentName(request), entryCount: count, minutes: minutes(request))
    _ = await apnsSender.broadcast(payload, settings: settings)
}

// MARK: control channel

func remoteStatus() -> [String: JSON] {
    let data = vault.snapshot()
    let remote: JSON = data.remote.map { settings in
        .object([
            "host": .string(settings.host), "port": .number(Double(settings.port)), "origin": .string(settings.origin),
            "ntfy_server": .string(settings.ntfyServer), "ntfy_topic": .string(settings.ntfyTopic),
            "ntfy_token_set": .bool(!(settings.ntfyToken ?? "").isEmpty),
            "approval_port": .number(Double(profile.approvalPort)),
            "credentials": .array(settings.credentials.map {
                .object(["id": .string($0.id), "name": .string($0.name), "created": .string(iso.string(from: $0.created))])
            }),
            "apns": settings.apns.map { apns in
                .object([
                    "team_id": .string(apns.teamID), "key_id": .string(apns.keyID), "topic": .string(apns.topic), "key_set": .bool(true),
                ])
            } ?? .null,
            "devices": .array(settings.devices.map { device in
                .object([
                    "id": .string(device.id), "name": .string(device.name), "created": .string(iso.string(from: device.created)),
                    "last_seen": device.lastSeen.map { .string(iso.string(from: $0)) } ?? .null,
                    "push": .bool(device.apnsToken != nil), "environment": .string(device.apnsEnvironment),
                ])
            }),
        ])
    } ?? .null
    let now = SystemContinuousClock().now()
    let pending = desk.pending().map { request -> JSON in
        .object([
            "id": .string(request.id),
            "agent": .object([
                "name": .string(agentName(request)), "verified": request.agent["verified"] ?? .bool(false),
                "client": request.agent["client"] ?? .null,
            ]),
            "entries": .array(request.entries.map { .string($0) }),
            "entry_names": .array(entryNames(request.entries).map { .string($0) }),
            "minutes": .number(Double(minutes(request))), "reason": .string(request.reason),
            "expires_in": .number(max(0, (request.expiresAt - now).rounded(.up))),
            "kind": .string(request.isCommand ? "command" : "access"), "command": request.command ?? .null,
        ])
    }
    return ["remote": remote, "pending_requests": .array(pending)]
}

/// Control ops of the remote approval; nil = not a remote op.
func handleRemote(_ op: String, _ request: JSON, actor: JSON = appActor) -> JSON? {
    func text(_ key: String) -> String? { if case .string(let value)? = request[key] { value } else { nil } }
    switch op {
    case "remote_save":
        let current = vault.snapshot().remote
        var host = (text("host") ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        if host.hasSuffix(".") { host.removeLast() }
        let port: Int = if case .number(let value)? = request["port"], value.isFinite, value == value.rounded() { Int(value) } else { -1 }
        var server = (text("ntfy_server") ?? RemoteSettings.defaultNtfyServer).trimmingCharacters(in: .whitespaces)
        while server.hasSuffix("/") { server.removeLast() }
        let token: String? = switch request["ntfy_token"] {
        case .string(let value)?: value.isEmpty ? nil : value
        case .null?: nil
        default: current?.ntfyToken
        }
        var settings = RemoteSettings(
            host: host, port: port, ntfyServer: server, ntfyTopic: (text("ntfy_topic") ?? "").trimmingCharacters(in: .whitespaces),
            ntfyToken: token, credentials: current?.host == host ? current?.credentials ?? [] : []
        )
        // Paired iPhones and APNs settings survive address changes (their keys are not bound to the host).
        settings.devices = current?.devices ?? []
        settings.apns = current?.apns
        if let problem = settings.validationError() { return failure(problem) }
        do {
            try vault.mutate { $0.remote = settings }
            return status()
        } catch let problem as VaultFailure {
            return failure(problem.code)
        } catch {
            return failure("keychain_failed")
        }

    case "remote_disable":
        do {
            try vault.mutate { $0.remote = nil }
            return status()
        } catch {
            return failure("keychain_failed")
        }

    case "remote_enroll":
        guard let settings = vault.snapshot().remote else { return failure("not_configured") }
        let enrollment = desk.openEnrollment()
        return status(adding: [
            "enroll_url": .string("\(settings.origin)/enroll/\(enrollment.token)"), "expires_in": .number(enrollment.expiresIn),
        ])

    case "remote_credential_delete", "remote_credential_rename":
        guard let id = text("id") else { return failure("bad_request") }
        var name: String?
        if op == "remote_credential_rename" {
            name = text("name").map(cleanLabel)
            guard let name, !name.isEmpty else { return failure("invalid_name") }
        }
        do {
            try vault.mutate { data in
                guard var settings = data.remote else { throw VaultFailure("not_configured") }
                if let name {
                    guard let index = settings.credentials.firstIndex(where: { $0.id == id }) else { throw VaultFailure("unknown_credential") }
                    settings.credentials[index].name = name
                } else {
                    settings.credentials.removeAll { $0.id == id }
                }
                data.remote = settings
            }
            return status()
        } catch let problem as VaultFailure {
            return failure(problem.code)
        } catch {
            return failure("keychain_failed")
        }

    case "remote_test_push":
        guard let settings = vault.snapshot().remote else { return failure("not_configured") }
        if let problem = blocking({ await testPush(settings) }) {
            return .object(["ok": .bool(false), "error": .string("push_failed"), "detail": .string(problem)])
        }
        return status(adding: ["push": .string("sent")])

    case "remote_apns_save":
        guard let current = vault.snapshot().remote else { return failure("not_configured") }
        let key = text("private_key") ?? current.apns?.privateKey ?? ""
        let apns = APNsSettings(
            teamID: (text("team_id") ?? "").trimmingCharacters(in: .whitespaces).uppercased(),
            keyID: (text("key_id") ?? "").trimmingCharacters(in: .whitespaces).uppercased(),
            privateKey: key.trimmingCharacters(in: .whitespacesAndNewlines),
            topic: (text("topic") ?? APNsSettings.defaultTopic).trimmingCharacters(in: .whitespaces)
        )
        if let problem = apns.validationError() { return failure(problem) }
        return mutateRemote { $0.apns = apns }

    case "remote_apns_clear":
        return mutateRemote { $0.apns = nil }

    case "remote_pair":
        guard let settings = vault.snapshot().remote else { return failure("not_configured") }
        let pairing = desk.openPairing()
        return status(adding: ["pair_url": .string(pairURL(settings, token: pairing.token)), "expires_in": .number(pairing.expiresIn)])

    case "remote_device_delete", "remote_device_rename":
        guard let id = text("id") else { return failure("bad_request") }
        let name = text("name").map(cleanLabel)
        if op == "remote_device_rename", (name ?? "").isEmpty { return failure("invalid_name") }
        return mutateRemote { settings in
            guard let index = settings.devices.firstIndex(where: { $0.id == id }) else { throw VaultFailure("unknown_device") }
            if op == "remote_device_rename", let name { settings.devices[index].name = name } else { settings.devices.remove(at: index) }
        }

    case "command_forget":
        guard let entry = text("entry"), let command = text("command") else { return failure("bad_request") }
        return forgetCommand(entry: entry, command: command, actor: actor)

    case "toolbox":
        guard case .object(var object) = toolboxJSON() else { return failure("internal") }
        object["ok"] = .bool(true)
        return .object(object)

    case "approve_request", "deny_request", "command_approve":
        guard let id = text("id") ?? text("request") else { return failure("bad_request") }
        let approver: Approver = actor == appActor ? .app : .cli(actor["name"]?.text ?? "?")
        var seconds: Double?
        if op == "approve_request", case .number(let minutes)? = request["minutes"] {
            guard (5...60).contains(minutes), minutes == minutes.rounded() else { return failure("invalid_duration") }
            seconds = minutes * 60
        }
        let remember = request["remember"] == .bool(true)
        let result = op == "deny_request" ? denyRequest(id, by: approver) : approveRequest(id, by: approver, seconds: seconds, remember: remember)
        switch result {
        case .success: return status()
        case .failure(let problem): return failure(problem.code)
        }

    default:
        return nil
    }
}

/// Changes the remote settings in the vault; full status on success.
func mutateRemote(_ change: (inout RemoteSettings) throws -> Void) -> JSON {
    do {
        try vault.mutate { data in
            guard var settings = data.remote else { throw VaultFailure("not_configured") }
            try change(&settings)
            data.remote = settings
        }
        return status()
    } catch let problem as VaultFailure {
        return failure(problem.code)
    } catch {
        return failure("keychain_failed")
    }
}

/// `finksafe://pair?o=<origin>&t=<token>`, opened by the iPhone app (QR code or link).
func pairURL(_ settings: RemoteSettings, token: String) -> String {
    let origin = settings.origin.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? settings.origin
    return "finksafe://pair?o=\(origin)&t=\(token)"
}

/// Test message on every configured channel; nil if at least one delivered, else the first problem.
func testPush(_ settings: RemoteSettings) async -> String? {
    var delivered = 0
    var problems: [String] = []
    if !settings.ntfyTopic.isEmpty {
        if let problem = await sendPush(settings, title: "Finksafe: Testnachricht", message: "Push-Nachrichten kommen an.", link: nil) {
            problems.append("ntfy: \(problem)")
        } else {
            delivered += 1
        }
    }
    if settings.apns != nil {
        let result = await apnsSender.broadcast(APNs.testPayload(), settings: settings)
        delivered += result.sent
        if let problem = result.problem { problems.append("APNs: \(problem)") }
    }
    if delivered > 0 { return nil }
    return problems.first ?? "kein Kanal eingerichtet"
}

/// Labels for passkeys: printable, trimmed, at most 40 characters.
func cleanLabel(_ text: String) -> String {
    String(text.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7f }.map(Character.init))
        .trimmingCharacters(in: .whitespaces).prefix(40).description
}
