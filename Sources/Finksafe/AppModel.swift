import Foundation
import LocalAuthentication

/// Owns the broker child process and the last status. Every vault operation goes through the JSON control channel.
@MainActor
final class AppModel: ObservableObject {
    struct Notice: Identifiable, Equatable {
        enum Tone { case info, success, failure }
        let id = UUID()
        let text: String
        let tone: Tone
    }

    @Published private(set) var status = VaultStatus.empty
    @Published private(set) var brokerRunning = false
    @Published private(set) var brokerText = "startet …"
    @Published var notice: Notice?

    static let grantSeconds = 3600

    private var broker: BrokerProcess?
    private var brokerGeneration = UUID()
    private var timer: Timer?
    private var inFlight = 0
    private var lastAuditSend = Date.distantPast

    /// `audit_log` verifies the whole file on every call, so it is never sent more often than this.
    static let auditInterval: TimeInterval = 2

    init() {
        signal(SIGPIPE, SIG_IGN)
        startBroker()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.poll() }
        }
    }

    // MARK: Broker lifecycle

    func startBroker() {
        broker?.terminate()
        broker = nil
        let generation = UUID()
        brokerGeneration = generation
        do {
            let process = try BrokerProcess { [weak self] in
                // A replaced broker exiting later must not mark the new one as gone.
                Task { @MainActor in
                    if self?.brokerGeneration == generation { self?.brokerExited() }
                }
            }
            let ready = try process.start()
            broker = process
            brokerRunning = true
            var text = "läuft · Port \(ready["port"] as? Int ?? 0)"
            if let profile = ready["profile"] as? String, profile != "production" { text += " · Profil \(profile)" }
            brokerText = text
            notice = nil
            Task { await poll() }
        } catch {
            brokerExited()
            brokerText = "nicht gestartet – Port belegt? Log: ~/Library/Logs/Finksafe/broker.log"
        }
    }

    private func brokerExited() {
        broker = nil
        brokerRunning = false
        brokerText = "beendet – alles gesperrt"
        status.grants = []
        status.entries = status.entries.map { $0.locked() }
    }

    private func poll() async {
        guard inFlight == 0 else { return }
        _ = await call("status")
    }

    // MARK: Control channel

    enum Reply {
        case ok([String: Any])
        case failure(String)
    }

    /// Sends one control request. Any reply that carries a status updates `status`.
    func call(_ op: String, _ params: [String: Any] = [:]) async -> Reply {
        guard let broker else { return .failure("unreachable") }
        inFlight += 1
        defer { inFlight -= 1 }
        var message = params
        message["op"] = op
        guard let reply = await broker.request(message) else { return .failure("unreachable") }
        guard reply["ok"] as? Bool == true else { return .failure(reply["error"] as? String ?? "unknown") }
        if let next = VaultStatus(reply: reply) { status = next }
        return .ok(reply)
    }

    func show(_ text: String, _ tone: Notice.Tone = .info) {
        notice = Notice(text: text, tone: tone)
    }

    /// Reads the audit log. Waits until `auditInterval` has passed since the last `audit_log`; nil on cancellation or failure.
    /// Does not count as in flight, so `status` polling continues unchanged.
    func auditLog(limit: Int, beforeSeq: Int? = nil, entry: String? = nil, agent: String? = nil) async -> AuditPage? {
        while true {
            let wait = lastAuditSend.addingTimeInterval(Self.auditInterval).timeIntervalSinceNow
            if wait <= 0 { break }
            do { try await Task.sleep(for: .seconds(wait)) } catch { return nil }
        }
        guard let broker else { return nil }
        lastAuditSend = Date()
        var message: [String: Any] = ["op": "audit_log", "limit": limit]
        if let beforeSeq { message["before_seq"] = beforeSeq }
        if let entry { message["entry"] = entry }
        if let agent { message["agent"] = agent }
        guard let reply = await broker.request(message), reply["ok"] as? Bool == true else { return nil }
        return AuditPage(reply: reply)
    }

    /// Touch ID only (no password fallback). On failure a notice is shown and the caller must send nothing.
    func authenticate(_ reason: String) async -> Bool {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            show("Touch ID ist nicht verfügbar – es wurde nichts gesendet.", .failure)
            return false
        }
        do {
            if try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { return true }
        } catch {}
        show("Touch ID abgebrochen oder fehlgeschlagen – es wurde nichts gesendet.", .failure)
        return false
    }

    // MARK: Operations

    /// `values`: text/url → String or NSNull; secret/totp → String (set), NSNull (clear), absent (unchanged).
    func saveEntry(id: String?, name: String, plugin: String, values: [String: Any]) async -> Result<String, BrokerFailure> {
        var entry: [String: Any] = ["name": name, "plugin": plugin, "values": values]
        if let id { entry["id"] = id }
        switch await call("save_entry", ["entry": entry]) {
        case .ok(let reply): return .success(reply["saved_id"] as? String ?? id ?? "")
        case .failure(let code): return .failure(BrokerFailure(code: code))
        }
    }

    func deleteEntry(_ entry: Entry) async -> Bool {
        report(await call("delete_entry", ["id": entry.id]), success: "„\(entry.name)“ gelöscht.")
    }

    func checkEntry(_ id: String) async -> String {
        switch await call("check_entry", ["id": id]) {
        case .ok(let reply): return reply["result"] as? String ?? "unknown"
        case .failure(let code): return code
        }
    }

    /// Touch ID must have been passed for this reveal before calling.
    func totpCode(entryID: String, field: String) async -> (code: String, remaining: Int)? {
        switch await call("totp_code", ["id": entryID, "field": field]) {
        case .ok(let reply):
            guard let code = reply["code"] as? String else { return nil }
            return (code, reply["remaining"] as? Int ?? 30)
        case .failure(let code):
            show(brokerMessage(code), .failure)
            return nil
        }
    }

    func createPasskey(entryID: String, field: String) async {
        report(await call("passkey_create", ["id": entryID, "field": field]), success: "Passkey erstellt und bei der Seite registriert.")
    }

    func deletePasskey(entryID: String, field: String) async {
        report(await call("passkey_delete", ["id": entryID, "field": field]), success: "Passkey gelöscht.")
    }

    /// Touch ID, then `grant` for 3600 s. `ids == nil` grants all entries.
    @discardableResult
    func grant(_ ids: [String]?, reason: String) async -> Bool {
        guard await authenticate(reason) else { return false }
        var params: [String: Any] = ["seconds": Self.grantSeconds]
        params["entries"] = ids ?? NSNull()
        return report(await call("grant", params), success: "Für 60 Minuten freigegeben.")
    }

    /// macOS shows its own keychain dialog; the reply is a status or `vault_unreadable`.
    func reloadVault() async {
        switch await call("reload_vault") {
        case .ok:
            if status.vaultReadable { show("Tresor wieder lesbar.", .success) } else { show(brokerMessage("vault_unreadable"), .failure) }
        case .failure(let code):
            show(brokerMessage(code), .failure)
        }
    }

    func lock() async {
        report(await call("lock"), success: "Alle Freigaben beendet.")
    }

    /// Touch ID, then `create_agent_key`. Returns the key; the model keeps no copy.
    func createAgentKey(name: String, entries: [String]?) async -> String? {
        guard await authenticate("Agentenschlüssel „\(name)“ erstellen") else { return nil }
        switch await call("create_agent_key", ["name": name, "entries": entries ?? NSNull()]) {
        case .ok(let reply): return reply["key"] as? String
        case .failure(let code):
            show(brokerMessage(code), .failure)
            return nil
        }
    }

    func revokeAgentKey(_ key: AgentKey) async {
        report(await call("revoke_agent_key", ["id": key.id]), success: "Schlüssel „\(key.name)“ widerrufen.")
    }

    @discardableResult
    private func report(_ reply: Reply, success: String) -> Bool {
        switch reply {
        case .ok:
            show(success, .success)
            return true
        case .failure(let code):
            show(brokerMessage(code), .failure)
            return false
        }
    }
}

struct BrokerFailure: Error {
    let code: String
    var message: String { brokerMessage(code) }
}

/// Reason text for Touch ID when granting entries.
func grantReason(_ names: [String]?) -> String {
    guard let names else { return "alle Einträge für 60 Minuten freigeben" }
    if names.count <= 3 { return names.map { "„\($0)“" }.joined(separator: ", ") + " für 60 Minuten freigeben" }
    return "\(names.count) Einträge für 60 Minuten freigeben"
}

private extension Entry {
    func locked() -> Entry {
        var copy = self
        copy.granted = false
        return copy
    }
}
