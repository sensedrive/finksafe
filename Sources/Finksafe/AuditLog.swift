import SwiftUI

/// One record of the broker's audit log (`audit_log` reply). Records are immutable once written.
struct AuditRecord: Identifiable, Hashable {
    struct Actor: Hashable {
        let kind: String
        let name: String
        let verified: Bool
        let client: String?
        let process: String?
        let pid: Int?
        let via: String?

        var isApp: Bool { kind == "app" }
    }

    let seq: Int
    let time: Date?
    let rawTime: String
    let actor: Actor
    let action: String
    let entryID: String?
    let entryName: String?
    let detail: String?
    let result: String?
    let durationMs: Int?

    var id: Int { seq }

    init?(_ dict: [String: Any]) {
        guard let seq = (dict["seq"] as? NSNumber)?.intValue else { return nil }
        self.seq = seq
        rawTime = dict["time"] as? String ?? ""
        time = parseAuditTime(rawTime)
        let actor = dict["actor"] as? [String: Any] ?? [:]
        self.actor = Actor(kind: actor["kind"] as? String ?? "agent",
                           name: actor["name"] as? String ?? "–",
                           verified: actor["verified"] as? Bool ?? false,
                           client: actor["client"] as? String,
                           process: actor["process"] as? String,
                           pid: (actor["pid"] as? NSNumber)?.intValue,
                           via: actor["via"] as? String)
        action = dict["action"] as? String ?? ""
        let entry = dict["entry"] as? [String: Any]
        entryID = entry?["id"] as? String
        entryName = entry?["name"] as? String ?? entryID
        detail = dict["detail"] as? String
        result = dict["result"] as? String
        durationMs = (dict["duration_ms"] as? NSNumber)?.intValue
    }

    func matches(_ query: String) -> Bool {
        [detail, entryName, actor.name].contains { $0?.localizedCaseInsensitiveContains(query) == true }
    }
}

enum AuditIntegrity: String {
    case ok, broken, unknown
}

/// One `audit_log` reply.
struct AuditPage {
    let integrity: AuditIntegrity
    let brokenAt: Int?
    let total: Int
    let agents: [String]
    let records: [AuditRecord]

    init(reply: [String: Any]) {
        integrity = AuditIntegrity(rawValue: reply["integrity"] as? String ?? "") ?? .unknown
        brokenAt = (reply["broken_at"] as? NSNumber)?.intValue
        total = (reply["total"] as? NSNumber)?.intValue ?? 0
        agents = reply["agents"] as? [String] ?? []
        records = (reply["records"] as? [[String: Any]] ?? []).compactMap(AuditRecord.init)
    }
}

func auditActionLabel(_ action: String) -> String {
    switch action {
    case "list_entries": return "Einträge gelistet"
    case "check_login": return "Login geprüft"
    case "request": return "Anfrage"
    case "unlock": return "Freigabe per Schlüssel"
    case "lock": return "Gesperrt"
    case "grant": return "Freigabe per Touch ID"
    case "save_entry": return "Eintrag gespeichert"
    case "delete_entry": return "Eintrag gelöscht"
    case "check_entry": return "Verbindung getestet"
    case "totp_code": return "OTP-Code angezeigt"
    case "copy_secret": return "Geheimnis kopiert"
    case "passkey_create": return "Passkey erstellt"
    case "passkey_delete": return "Passkey gelöscht"
    case "create_agent_key": return "Agentenschlüssel erstellt"
    case "revoke_agent_key": return "Agentenschlüssel widerrufen"
    case "reload_vault": return "Tresor freigegeben"
    case "sync_create": return "Sync-Verbund angelegt"
    case "sync_join": return "Sync-Beitritt angefragt"
    case "sync_approve": return "Gerät zugelassen"
    case "sync_remove": return "Gerät entfernt"
    case "sync_leave": return "Sync-Verbund verlassen"
    case "sync_overwritten": return "Änderung beim Abgleich überschrieben"
    case "exec": return "Befehl ausgeführt"
    case "command_remember": return "Befehl gemerkt"
    case "command_forget": return "Befehl vergessen"
    case "notaus": return "Not-Aus"
    case "notaus_lift": return "Not-Aus aufgehoben"
    default: return action
    }
}

/// Audit actions of the „Befehle“ filter.
let auditCommandActions = ["exec", "command_remember", "command_forget"]

/// Green for success, red for client errors and refusals, orange for locked/expired, nil otherwise.
func auditResultColor(_ result: String?) -> Color? {
    guard let result = result?.lowercased() else { return nil }
    if result.hasPrefix("http "), let code = Int(result.dropFirst(5).prefix(3)) {
        switch code {
        case 200..<300: return .green
        case 400..<500: return .red
        default: return nil
        }
    }
    if result.hasPrefix("exit "), let code = Int(result.dropFirst(5)) {
        return code == 0 ? .green : .red
    }
    switch result {
    case "ok", "success", "unlocked": return .green
    case "denied", "emergency_stop", "triggered": return .red
    case "locked", "expired", "timeout", "not_granted": return .orange
    default: return result.hasPrefix("invalid") || result == "secret_in_arguments" ? .red : nil
    }
}

func auditDuration(_ ms: Int?) -> String {
    guard let ms else { return "–" }
    return "\(ms) ms"
}

private let isoFractional: ISO8601DateFormatter = {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return formatter
}()

private let isoPlain = ISO8601DateFormatter()

private let shortTimeFormatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "de_DE")
    formatter.dateFormat = "dd.MM. HH:mm:ss"
    return formatter
}()

private let fullTimeFormatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "de_DE")
    formatter.dateFormat = "dd.MM.yyyy HH:mm:ss.SSS"
    return formatter
}()

private func parseAuditTime(_ string: String) -> Date? {
    isoFractional.date(from: string) ?? isoPlain.date(from: string)
}

/// Local time as `dd.MM. HH:mm:ss`.
func auditShortTime(_ record: AuditRecord) -> String {
    record.time.map(shortTimeFormatter.string) ?? record.rawTime
}

/// Local time with year and milliseconds.
func auditFullTime(_ record: AuditRecord) -> String {
    record.time.map(fullTimeFormatter.string) ?? record.rawTime
}
