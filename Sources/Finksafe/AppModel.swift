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
    /// Shows the confirmation dialog of the Not-Aus (sidebar button and app menu).
    @Published var confirmEmergency = false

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

    #if DEBUG
    /// Sample status without a broker, for rendering views (see ShotRenderer).
    init(preview: VaultStatus) {
        status = preview
        brokerRunning = true
        brokerText = "Vorschau"
    }
    #endif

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
        status.pendingRequests = []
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
        guard let reply = await send(op, params) else { return .failure("unreachable") }
        guard reply["ok"] as? Bool == true else { return .failure(reply["error"] as? String ?? "unknown") }
        return .ok(reply)
    }

    /// Like `call`, but returns the raw reply (also on failure, for fields such as `detail`); nil if unreachable.
    private func send(_ op: String, _ params: [String: Any]) async -> [String: Any]? {
        guard let broker else { return nil }
        inFlight += 1
        defer { inFlight -= 1 }
        var message = params
        message["op"] = op
        guard let reply = await broker.request(message) else { return nil }
        if let next = VaultStatus(reply: reply) { status = next }
        return reply
    }

    func show(_ text: String, _ tone: Notice.Tone = .info) {
        notice = Notice(text: text, tone: tone)
    }

    /// Reads the audit log. Waits until `auditInterval` has passed since the last `audit_log`; nil on cancellation or failure.
    /// Does not count as in flight, so `status` polling continues unchanged.
    func auditLog(limit: Int, beforeSeq: Int? = nil, entry: String? = nil, agent: String? = nil,
                  actions: [String]? = nil) async -> AuditPage? {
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
        if let actions { message["actions"] = actions }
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

    /// Touch ID, then `copy_secret`; the value goes straight to the clipboard and is not kept.
    func copySecret(entry: Entry, field: PluginField) async {
        guard await authenticate("„\(field.label)“ von „\(entry.name)“ kopieren") else { return }
        switch await call("copy_secret", ["id": entry.id, "field": field.key]) {
        case .ok(let reply):
            guard let value = reply["value"] as? String else { return show(brokerMessage("unknown"), .failure) }
            Clipboard.copySecret(value)
            show("\(field.label) kopiert – die Zwischenablage wird nach \(Int(Clipboard.secretLifetime)) Sekunden geleert.", .success)
        case .failure(let code):
            show(brokerMessage(code), .failure)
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
        guard allowedOutsideEmergency(), await authenticate(reason) else { return false }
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

    // MARK: Not-Aus

    /// After the confirmation dialog (no Touch ID): `notaus_trigger` locks every instance of the Verbund.
    func triggerEmergency() async {
        report(await call("notaus_trigger"), success: "Not-Aus ausgelöst – alle Instanzen sind gesperrt.")
    }

    /// Touch ID, then `notaus_lift` for every instance. Cancelled Touch ID: the Not-Aus stays active.
    func liftEmergency() async {
        guard await authenticate("den Not-Aus auf allen Instanzen aufheben") else { return }
        report(await call("notaus_lift"), success: "Not-Aus aufgehoben – alles bleibt gesperrt, bis du freigibst.")
    }

    /// False while the Not-Aus is active: granting and approving would only be refused, so it says so and nothing is sent.
    private func allowedOutsideEmergency() -> Bool {
        guard status.emergencyActive else { return true }
        show(emergencyGrantHint, .failure)
        return false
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

    // MARK: Fernfreigabe

    enum TokenChange {
        case keep, clear, set(String)
    }

    /// Touch ID, then `remote_save`. Changing the host drops the passkeys (they are bound to it).
    func saveRemote(host: String, port: Int, ntfyServer: String, ntfyTopic: String, ntfyToken: TokenChange) async -> Bool {
        guard await authenticate("Einstellungen der Fernfreigabe sichern") else { return false }
        var params: [String: Any] = ["host": host, "port": port, "ntfy_server": ntfyServer, "ntfy_topic": ntfyTopic]
        switch ntfyToken {
        case .keep: break
        case .clear: params["ntfy_token"] = NSNull()
        case .set(let token): params["ntfy_token"] = token
        }
        return report(await call("remote_save", params), success: "Fernfreigabe gesichert.")
    }

    func disableRemote() async {
        report(await call("remote_disable"), success: "Fernfreigabe ausgeschaltet, Passkeys und gekoppelte iPhones gelöscht.")
    }

    /// Touch ID, then `remote_enroll`. Returns the one-time enrollment link and its lifetime in seconds.
    func enrollRemote() async -> (url: String, expiresIn: Int)? {
        await oneTimeLink("remote_enroll", key: "enroll_url", reason: "iPhone für die Fernfreigabe hinzufügen")
    }

    /// Touch ID, then `remote_pair`. Returns the one-time `finksafe://pair` link for the iPhone app and its lifetime.
    func pairDevice() async -> (url: String, expiresIn: Int)? {
        await oneTimeLink("remote_pair", key: "pair_url", reason: "iPhone mit der Finksafe-App koppeln")
    }

    private func oneTimeLink(_ op: String, key: String, reason: String) async -> (url: String, expiresIn: Int)? {
        guard await authenticate(reason) else { return nil }
        switch await call(op) {
        case .ok(let reply):
            guard let url = reply[key] as? String else {
                show(brokerMessage("unknown"), .failure)
                return nil
            }
            return (url, intValue(reply["expires_in"]) ?? 600)
        case .failure(let code):
            show(remoteMessage(code), .failure)
            return nil
        }
    }

    func deleteRemoteCredential(_ credential: RemoteCredential) async {
        report(await call("remote_credential_delete", ["id": credential.id]), success: "Passkey „\(credential.name)“ gelöscht.")
    }

    func renameRemoteCredential(_ credential: RemoteCredential, to name: String) async {
        report(await call("remote_credential_rename", ["id": credential.id, "name": name]), success: "Passkey umbenannt in „\(name)“.")
    }

    /// Touch ID, then `remote_apns_save`. `keyFile` (the .p8 from Apple) is read only here and sent as `private_key`;
    /// nil keeps the stored key. The key text is not kept anywhere in the app.
    func saveAPNs(teamID: String, keyID: String, topic: String, keyFile: URL?) async -> Bool {
        guard await authenticate("Einstellungen für Apple-Push sichern") else { return false }
        var params: [String: Any] = ["team_id": teamID, "key_id": keyID, "topic": topic]
        if let keyFile {
            guard let key = Self.readKeyFile(keyFile) else {
                show("Schlüsseldatei „\(keyFile.lastPathComponent)“ nicht lesbar.", .failure)
                return false
            }
            params["private_key"] = key
        }
        return report(await call("remote_apns_save", params), success: "Apple-Push gesichert.", messages: remoteMessage)
    }

    /// A .p8 is a few hundred bytes of PEM; anything large or non-UTF-8 is not one.
    private static func readKeyFile(_ url: URL) -> String? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url), data.count <= 16_384 else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func clearAPNs() async {
        report(await call("remote_apns_clear"), success: "Apple-Push ausgeschaltet.", messages: remoteMessage)
    }

    func deleteDevice(_ device: PairedDevice) async {
        report(await call("remote_device_delete", ["id": device.id]), success: "„\(device.name)“ entkoppelt.", messages: remoteMessage)
    }

    func renameDevice(_ device: PairedDevice, to name: String) async {
        report(await call("remote_device_rename", ["id": device.id, "name": name]), success: "iPhone umbenannt in „\(name)“.",
               messages: remoteMessage)
    }

    func testPush() async {
        guard let reply = await send("remote_test_push", [:]) else {
            show(brokerMessage("unreachable"), .failure)
            return
        }
        if reply["ok"] as? Bool == true {
            show("Testnachricht gesendet – sie sollte gleich auf dem iPhone erscheinen.", .success)
            return
        }
        let code = reply["error"] as? String ?? "unknown"
        let detail = (reply["detail"] as? String).map { " (\($0))" } ?? ""
        show(code == "push_failed" ? "Testnachricht fehlgeschlagen\(detail)." : remoteMessage(code), .failure)
    }

    /// Touch ID naming agent and entries, then `approve_request`.
    func approveRequest(_ request: PendingRequest) async {
        guard allowedOutsideEmergency(), await authenticate(remoteGrantReason(request)) else { return }
        report(await call("approve_request", ["id": request.id]),
               success: "Freigegeben für \(request.agentName) · \(request.minutes) Min.")
    }

    func denyRequest(_ request: PendingRequest) async {
        report(await call("deny_request", ["id": request.id]), success: "Anfrage von \(request.agentName) abgelehnt.")
    }

    /// Touch ID naming agent, program and entry, then `command_approve`. `remember` stores the command for the entry.
    func approveCommand(_ request: PendingRequest, remember: Bool) async -> Bool {
        guard let command = request.command, allowedOutsideEmergency() else { return false }
        let reason = "\(request.agentName): \(command.program) für „\(command.entryName)“ "
            + (remember ? "ausführen und merken" : "einmal ausführen")
        guard await authenticate(reason) else { return false }
        return report(await call("command_approve", ["request": request.id, "remember": remember]),
                      success: remember ? "Befehl ausgeführt und für „\(command.entryName)“ gemerkt."
                                        : "Befehl einmal zugelassen.")
    }

    /// Touch ID, then `command_forget`: the command needs a confirmation again next time.
    func forgetCommand(_ command: RememberedCommand, entry: Entry) async {
        guard await authenticate("gemerkten Befehl „\(command.tool ?? command.argvDisplay.first ?? "")“ für „\(entry.name)“ vergessen")
        else { return }
        report(await call("command_forget", ["entry": entry.id, "command": command.id]),
               success: "Befehl vergessen – beim nächsten Mal wird wieder gefragt.")
    }

    /// `toolbox`: every tool profile with install state and fitting entries; nil if the broker did not answer.
    func toolbox() async -> [ToolInfo]? {
        guard let reply = await send("toolbox", [:]), let tools = reply["tools"] as? [[String: Any]] else { return nil }
        return tools.compactMap(ToolInfo.init)
    }

    // MARK: Synchronisation

    /// Touch ID, then `sync_create`: this device founds the sync group in `folder`.
    func createSync(folder: URL, name: String) async -> Bool {
        guard await authenticate("einen neuen Sync-Verbund im Ordner „\(folder.lastPathComponent)“ anlegen") else { return false }
        return report(await call("sync_create", ["folder": folder.path, "name": name]),
                      success: "Verbund angelegt – weitere Geräte können jetzt beitreten.", messages: syncMessage)
    }

    /// Touch ID, then `sync_join`: writes this device's member file; it stays pending until another member approves.
    func joinSync(folder: URL, name: String) async -> Bool {
        guard await authenticate("dem Sync-Verbund im Ordner „\(folder.lastPathComponent)“ beitreten") else { return false }
        return report(await call("sync_join", ["folder": folder.path, "name": name]),
                      success: "Beitritt angefragt – jetzt auf einem Gerät im Verbund den Prüfcode vergleichen und zulassen.",
                      messages: syncMessage)
    }

    /// Touch ID, then `sync_approve`. The caller has let the user compare the fingerprint.
    func approveSyncMember(_ request: SyncJoinRequest) async -> Bool {
        guard await authenticate("„\(request.name)“ in den Sync-Verbund aufnehmen") else { return false }
        return report(await call("sync_approve", ["member": request.id]),
                      success: "„\(request.name)“ zugelassen – das Gerät holt sich den Tresor beim nächsten Abgleich.",
                      messages: syncMessage)
    }

    /// Touch ID, then `sync_remove`: revokes the member and rotates the vault key. Also used to reject a join request.
    func removeSyncMember(id: String, name: String, pending: Bool) async {
        let reason = pending ? "Beitrittsanfrage von „\(name)“ ablehnen" : "„\(name)“ aus dem Sync-Verbund entfernen"
        guard await authenticate(reason) else { return }
        report(await call("sync_remove", ["member": id]),
               success: pending ? "Anfrage von „\(name)“ abgelehnt." : "„\(name)“ entfernt – der Tresorschlüssel wurde gewechselt.",
               messages: syncMessage)
    }

    /// Touch ID, then `sync_leave`: drops the sync state on this device; vault and folder files stay.
    func leaveSync() async {
        guard await authenticate("den Sync-Verbund verlassen") else { return }
        report(await call("sync_leave"), success: "Verbund verlassen – dieser Rechner synchronisiert nicht mehr.", messages: syncMessage)
    }

    func syncNow() async {
        switch await call("sync_now") {
        case .ok:
            if let error = status.sync?.lastError { show(syncMessage(error), .failure) } else { show("Synchronisiert.", .success) }
        case .failure(let code):
            show(syncMessage(code), .failure)
        }
    }

    /// `not_configured` here means the Fernfreigabe, not an entry's credentials.
    private func remoteMessage(_ code: String) -> String {
        code == "not_configured" ? "Fernfreigabe nicht eingerichtet – zuerst die Einstellungen sichern." : brokerMessage(code)
    }

    @discardableResult
    private func report(_ reply: Reply, success: String, messages: (String) -> String = brokerMessage) -> Bool {
        switch reply {
        case .ok:
            show(success, .success)
            return true
        case .failure(let code):
            show(messages(code), .failure)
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

/// Reason text for Touch ID when approving a remote request.
func remoteGrantReason(_ request: PendingRequest) -> String {
    let names = request.entryNames
    let what = names.count <= 3 ? names.map { "„\($0)“" }.joined(separator: ", ") : "\(names.count) Einträge"
    return "\(request.agentName): \(what) für \(request.minutes) Minuten freigeben"
}

private extension Entry {
    func locked() -> Entry {
        var copy = self
        copy.granted = false
        return copy
    }
}
