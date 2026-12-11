import Foundation

/// Snapshot of the broker's `status` reply. The app never receives secret values, only whether they are set.
struct VaultStatus {
    var plugins: [Plugin] = []
    var entries: [Entry] = []
    var grants: [Grant] = []
    var agentKeys: [AgentKey] = []
    var lastActivity: LastActivity?
    /// False when the broker cannot read the vault keychain item (e.g. after a re-signed build).
    var vaultReadable = true
    /// Fernfreigabe settings; nil = not configured.
    var remote: RemoteStatus?
    /// Open `request_access` requests, oldest first.
    var pendingRequests: [PendingRequest] = []
    /// Vault synchronisation; nil = this device is in no sync group.
    var sync: SyncStatus?
    /// Not-Aus of the whole Verbund; nil = broker without Not-Aus.
    var emergency: EmergencyStatus?

    static let empty = VaultStatus()

    /// Returns nil unless the reply carries a status (`ok` plus `plugins`/`entries`).
    init?(reply: [String: Any]) {
        guard reply["ok"] as? Bool == true, reply["entries"] != nil || reply["plugins"] != nil else { return nil }
        plugins = (reply["plugins"] as? [[String: Any]] ?? []).compactMap(Plugin.init)
        entries = (reply["entries"] as? [[String: Any]] ?? []).compactMap(Entry.init)
        grants = (reply["grants"] as? [[String: Any]] ?? []).compactMap(Grant.init)
        agentKeys = (reply["agent_keys"] as? [[String: Any]] ?? []).compactMap(AgentKey.init)
        lastActivity = (reply["last_activity"] as? [String: Any]).flatMap(LastActivity.init)
        vaultReadable = reply["vault"] as? String != "unreadable"
        remote = (reply["remote"] as? [String: Any]).flatMap(RemoteStatus.init)
        pendingRequests = (reply["pending_requests"] as? [[String: Any]] ?? []).compactMap(PendingRequest.init)
        sync = (reply["sync"] as? [String: Any]).flatMap(SyncStatus.init)
        emergency = (reply["notaus"] as? [String: Any]).flatMap(EmergencyStatus.init)
    }

    private init() {}

    func plugin(_ id: String) -> Plugin? { plugins.first { $0.id == id } }
    func entry(_ id: String) -> Entry? { entries.first { $0.id == id } }

    func entryNames(_ ids: [String]?) -> String {
        guard let ids else { return "Alle Einträge" }
        if ids.isEmpty { return "Keine Einträge" }
        return ids.map { entry($0)?.name ?? $0 }.joined(separator: ", ")
    }

    /// Longest remaining time of any grant covering the entry.
    func remaining(for entryID: String) -> Int? {
        grants.filter { $0.entries?.contains(entryID) ?? true }.map(\.remaining).max()
    }

    /// While active, nothing opens access until a human lifts the Not-Aus.
    var emergencyActive: Bool { emergency?.active == true }

    var grantedCount: Int { entries.filter(\.granted).count }
    var maxRemaining: Int? { grants.map(\.remaining).max() }
}

struct Plugin: Identifiable, Hashable {
    let id: String
    let name: String
    let description: String
    let hasCheck: Bool
    let passkeyRegistration: Bool
    /// False for plugins without HTTP routes (`base` null): no login check, used only for commands.
    let http: Bool
    let fields: [PluginField]

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? id
        description = dict["description"] as? String ?? ""
        hasCheck = dict["has_check"] as? Bool ?? false
        passkeyRegistration = dict["passkey_registration"] as? Bool ?? false
        if let http = dict["http"] as? Bool {
            self.http = http
        } else if let base = dict["base"] {
            self.http = !((base as? String)?.isEmpty ?? true)
        } else {
            // Older broker without `base` in the plugin info: every plugin had HTTP.
            http = true
        }
        fields = (dict["fields"] as? [[String: Any]] ?? []).compactMap(PluginField.init)
    }

    var symbol: String {
        if id.contains("hetzner") || id.contains("digitalocean") { return "server.rack" }
        if id.contains("payload") || id.contains("directus") { return "doc.richtext" }
        return "key"
    }
}

struct PluginField: Identifiable, Hashable {
    enum Kind: String { case text, url, secret, totp, passkey }

    let key: String
    let label: String
    let kind: Kind
    let required: Bool
    let defaultValue: String?
    let example: String?
    let help: String?
    /// Multi-line value such as a private key or a kubeconfig.
    let multiline: Bool

    var id: String { key }

    init?(_ dict: [String: Any]) {
        guard let key = dict["key"] as? String, let kind = Kind(rawValue: dict["type"] as? String ?? "") else { return nil }
        self.key = key
        self.kind = kind
        label = dict["label"] as? String ?? key
        required = dict["required"] as? Bool ?? false
        defaultValue = dict["default"] as? String
        example = dict["example"] as? String
        help = dict["help"] as? String
        multiline = dict["multiline"] as? Bool ?? false
    }
}

struct Passkey: Hashable {
    let created: Date?
    let rpID: String?
}

struct Entry: Identifiable, Hashable {
    let id: String
    let name: String
    let plugin: String
    let values: [String: String]
    let secrets: [String: Bool]
    /// Every passkey field of the plugin; nil value = no passkey.
    let passkeys: [String: Passkey?]
    /// Commands remembered for this entry (`command_approve` with `remember`).
    let commands: [RememberedCommand]
    var granted: Bool

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? id
        plugin = dict["plugin"] as? String ?? ""
        values = (dict["values"] as? [String: Any] ?? [:]).compactMapValues { $0 as? String }
        secrets = (dict["secrets"] as? [String: Any] ?? [:]).compactMapValues { $0 as? Bool }
        passkeys = (dict["passkeys"] as? [String: Any] ?? [:]).mapValues { value -> Passkey? in
            guard let info = value as? [String: Any] else { return nil }
            return Passkey(created: (info["created"] as? String).flatMap(parseDate), rpID: info["rp_id"] as? String)
        }
        commands = (dict["commands"] as? [[String: Any]] ?? []).compactMap(RememberedCommand.init)
        granted = dict["granted"] as? Bool ?? false
    }

    /// Main identifier for list rows: host of the first url field, else an e-mail address, else the first text value.
    func identifier(plugin: Plugin?) -> String? {
        let fields = plugin?.fields ?? []
        for field in fields where field.kind == .url {
            if let value = values[field.key], !value.isEmpty {
                return URL(string: value)?.host() ?? value
            }
        }
        if let email = values.first(where: { $0.value.contains("@") })?.value { return email }
        for field in fields where field.kind == .text {
            if let value = values[field.key], !value.isEmpty { return value }
        }
        return nil
    }
}

/// `entries[].commands[]` of the status: a remembered command as shown to humans (no secret values).
struct RememberedCommand: Identifiable, Hashable {
    /// Fingerprint of the command spec.
    let id: String
    let argvDisplay: [String]
    let tool: String?
    let cwd: String?
    let created: Date?
    let lastUsed: Date?
    let uses: Int

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        argvDisplay = dict["argv_display"] as? [String] ?? []
        tool = (dict["tool"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        cwd = (dict["cwd"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        created = (dict["created"] as? String).flatMap(parseDate)
        lastUsed = (dict["last_used"] as? String).flatMap(parseDate)
        uses = intValue(dict["uses"]) ?? 0
    }

    var commandLine: String { displayCommandLine(argvDisplay) }
}

struct Grant: Identifiable, Hashable {
    let id: String
    let source: String
    let entries: [String]?
    let remaining: Int

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        source = dict["source"] as? String ?? ""
        entries = dict["entries"] as? [String]
        remaining = dict["remaining"] as? Int ?? 0
    }
}

struct AgentKey: Identifiable, Hashable {
    let id: String
    let name: String
    let entries: [String]?
    let created: Date?

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? id
        entries = dict["entries"] as? [String]
        created = (dict["created"] as? String).flatMap(parseDate)
    }
}

struct LastActivity: Hashable {
    let label: String
    let secondsAgo: Int

    init?(_ dict: [String: Any]) {
        guard let label = dict["label"] as? String else { return nil }
        self.label = label
        secondsAgo = dict["seconds_ago"] as? Int ?? 0
    }

    var text: String {
        let ago: String
        switch secondsAgo {
        case ..<60: ago = "vor \(secondsAgo) s"
        case ..<3600: ago = "vor \(secondsAgo / 60) min"
        default: ago = "vor \(secondsAgo / 3600) h"
        }
        return "\(label) · \(ago)"
    }
}

struct RemoteCredential: Identifiable, Hashable {
    let id: String
    let name: String
    let created: Date?

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? "Passkey"
        created = (dict["created"] as? String).flatMap(parseDate)
    }
}

/// `remote` object of the status. The ntfy token itself never leaves the broker.
struct RemoteStatus: Hashable {
    let host: String
    let port: Int
    let origin: String
    let ntfyServer: String
    let ntfyTopic: String
    let ntfyTokenSet: Bool
    let approvalPort: Int
    let credentials: [RemoteCredential]
    /// Apple push settings without the key; nil = not configured.
    let apns: APNsStatus?
    /// iPhones paired with the Finksafe app.
    let devices: [PairedDevice]

    init?(_ dict: [String: Any]) {
        guard let host = dict["host"] as? String else { return nil }
        self.host = host
        port = intValue(dict["port"]) ?? 443
        origin = dict["origin"] as? String ?? "https://\(host)"
        ntfyServer = dict["ntfy_server"] as? String ?? ""
        ntfyTopic = dict["ntfy_topic"] as? String ?? ""
        ntfyTokenSet = dict["ntfy_token_set"] as? Bool ?? false
        approvalPort = intValue(dict["approval_port"]) ?? 47125
        credentials = (dict["credentials"] as? [[String: Any]] ?? []).compactMap(RemoteCredential.init)
        apns = (dict["apns"] as? [String: Any]).map(APNsStatus.init)
        devices = (dict["devices"] as? [[String: Any]] ?? []).compactMap(PairedDevice.init)
    }

    /// Address to subscribe to in the ntfy app.
    var subscribeURL: String {
        (ntfyServer.hasSuffix("/") ? String(ntfyServer.dropLast()) : ntfyServer) + "/" + ntfyTopic
    }
}

/// `remote.apns` of the status. The private key never leaves the broker, only `key_set`.
struct APNsStatus: Hashable {
    static let defaultTeamID = "VFXBBQ3LQC"
    static let defaultTopic = "de.finksmart.finksafe.ios"

    let teamID: String
    let keyID: String
    let topic: String
    let keySet: Bool

    init(_ dict: [String: Any]) {
        teamID = dict["team_id"] as? String ?? ""
        keyID = dict["key_id"] as? String ?? ""
        topic = dict["topic"] as? String ?? Self.defaultTopic
        keySet = dict["key_set"] as? Bool ?? false
    }
}

/// iPhone paired with the Finksafe app (`remote.devices`).
struct PairedDevice: Identifiable, Hashable {
    let id: String
    let name: String
    let created: Date?
    let lastSeen: Date?
    /// The device sent an APNs token.
    let push: Bool
    /// "sandbox" | "production"
    let environment: String

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? "iPhone"
        created = (dict["created"] as? String).flatMap(parseDate)
        lastSeen = (dict["last_seen"] as? String).flatMap(parseDate)
        push = dict["push"] as? Bool ?? false
        environment = dict["environment"] as? String ?? "production"
    }

    var environmentLabel: String { environment == "sandbox" ? "Sandbox" : "Produktion" }
}

struct PendingRequest: Identifiable, Hashable {
    let id: String
    let agentName: String
    let agentVerified: Bool
    let entries: [String]
    let entryNames: [String]
    let minutes: Int
    let reason: String
    let expiresIn: Int
    /// Set for `kind: "command"`; nil for access requests.
    let command: CommandRequest?

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        let agent = dict["agent"] as? [String: Any] ?? [:]
        let name = (agent["name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        agentName = name ?? (agent["client"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "Ein Agent"
        agentVerified = agent["verified"] as? Bool ?? false
        entries = dict["entries"] as? [String] ?? []
        entryNames = dict["entry_names"] as? [String] ?? entries
        minutes = intValue(dict["minutes"]) ?? 60
        reason = dict["reason"] as? String ?? ""
        expiresIn = intValue(dict["expires_in"]) ?? 0
        if dict["kind"] as? String == "command" {
            // A command request without its command object cannot be shown exactly as it will run: skip it.
            guard let info = dict["command"] as? [String: Any] else { return nil }
            command = CommandRequest(info, fallbackEntry: entries.first ?? "", fallbackName: entryNames.first)
        } else {
            command = nil
        }
    }
}

/// `pending_requests[].command`: what will run and where the secret goes; templates only, no secret values.
struct CommandRequest: Hashable {
    struct Risk: Hashable {
        let code: String
        let text: String

        /// Code execution, readers, network and agent-chosen injection can leak the secret; the rest needs a look.
        var severe: Bool { ["shell", "reader", "network", "custom_injection"].contains(code) }
    }

    let entry: String
    let entryName: String
    let argvDisplay: [String]
    let envKeys: [String]
    let stdin: Bool
    let files: [String]
    let cwd: String?
    let tool: String?
    let risks: [Risk]
    let persists: String?

    init(_ dict: [String: Any], fallbackEntry: String, fallbackName: String?) {
        entry = dict["entry"] as? String ?? fallbackEntry
        entryName = dict["entry_name"] as? String ?? fallbackName ?? entry
        argvDisplay = dict["argv_display"] as? [String] ?? []
        envKeys = (dict["env_keys"] as? [String] ?? []).sorted()
        stdin = dict["stdin"] as? Bool ?? false
        files = dict["files"] as? [String] ?? []
        cwd = (dict["cwd"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        tool = (dict["tool"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        risks = (dict["risks"] as? [[String: Any]] ?? []).compactMap { risk in
            guard let code = risk["code"] as? String else { return nil }
            return Risk(code: code, text: risk["text"] as? String ?? code)
        }
        persists = (dict["persists"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    var commandLine: String { displayCommandLine(argvDisplay) }
    /// Program name for short texts (Touch ID reason, banner).
    var program: String { tool ?? argvDisplay.first.map { ($0 as NSString).lastPathComponent } ?? "Befehl" }
}

/// One line for humans: arguments with spaces or quotes are quoted, like a shell would need them.
/// Placeholders such as `‹Datei key›` stay as they are.
func displayCommandLine(_ argv: [String]) -> String {
    argv.map { arg in
        let bare = arg.replacingOccurrences(of: "‹[^›]*›", with: "x", options: .regularExpression)
        if !bare.isEmpty, bare.allSatisfy({ $0.isLetter || $0.isNumber || "-_./=:,@%+{}".contains($0) }) { return arg }
        if !arg.contains("'") { return "'\(arg)'" }
        if !arg.contains(where: { "\"$`\\!".contains($0) }) { return "\"\(arg)\"" }
        return "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
    .joined(separator: " ")
}

/// `tools[]` of the `toolbox` reply.
struct ToolInfo: Identifiable, Hashable {
    let id: String
    let name: String
    let binaries: [String]
    let installed: Bool
    let path: String?
    /// Ids of the entries this tool fits.
    let entries: [String]
    let examples: [[String]]
    let help: String?
    let persists: String?
    /// Package per package manager (`brew`, `apt`).
    let install: [String: String]

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? id
        binaries = dict["binaries"] as? [String] ?? []
        installed = dict["installed"] as? Bool ?? false
        path = (dict["path"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        entries = dict["entries"] as? [String] ?? []
        examples = dict["examples"] as? [[String]] ?? []
        help = (dict["help"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        persists = (dict["persists"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        install = (dict["install"] as? [String: Any] ?? [:]).compactMapValues { $0 as? String }
    }

    var brewCommand: String? { install["brew"].map { "brew install \($0)" } }
}

/// `sync` object of the status. Holds no key material, only ids, names and fingerprints.
struct SyncStatus: Hashable {
    let folder: String
    let deviceID: String
    let deviceName: String
    /// False while this device waits for another member to approve it.
    let joined: Bool
    /// This device's fingerprint, compared by the human before approving.
    let fingerprint: String
    let members: [SyncDevice]
    let pending: [SyncJoinRequest]
    let lastSync: Date?
    /// Error code (or text) of the last failed sync run; nil after a successful one.
    let lastError: String?

    init?(_ dict: [String: Any]) {
        guard let folder = dict["folder"] as? String else { return nil }
        self.folder = folder
        deviceID = dict["device_id"] as? String ?? ""
        deviceName = dict["device_name"] as? String ?? ""
        joined = dict["joined"] as? Bool ?? false
        fingerprint = dict["fingerprint"] as? String ?? ""
        members = (dict["members"] as? [[String: Any]] ?? []).compactMap(SyncDevice.init)
        pending = (dict["pending"] as? [[String: Any]] ?? []).compactMap(SyncJoinRequest.init)
        lastSync = (dict["last_sync"] as? String).flatMap(parseDate)
        lastError = (dict["last_error"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }
}

/// Member of the sync group (`sync.members`).
struct SyncDevice: Identifiable, Hashable {
    let id: String
    let name: String
    let platform: String
    let fingerprint: String
    let isSelf: Bool
    let revoked: Bool
    /// When its device document was last written; nil = never.
    let lastSeen: Date?

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? id
        platform = dict["platform"] as? String ?? ""
        fingerprint = dict["fingerprint"] as? String ?? ""
        isSelf = dict["self"] as? Bool ?? false
        revoked = dict["revoked"] as? Bool ?? false
        lastSeen = (dict["last_seen"] as? String).flatMap(parseDate)
    }
}

/// Device asking to join (`sync.pending`): it wrote its member file but has no key envelope yet.
struct SyncJoinRequest: Identifiable, Hashable {
    let id: String
    let name: String
    let platform: String
    let fingerprint: String

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = dict["name"] as? String ?? id
        platform = dict["platform"] as? String ?? ""
        fingerprint = dict["fingerprint"] as? String ?? ""
    }
}

/// SF Symbol for a sync platform (`macos`, `linux`, `ios`).
func syncPlatformSymbol(_ platform: String) -> String {
    switch platform {
    case "linux": return "server.rack"
    case "ios": return "iphone"
    default: return "desktopcomputer"
    }
}

func syncPlatformLabel(_ platform: String) -> String {
    switch platform {
    case "macos": return "Mac"
    case "linux": return "Linux"
    case "ios": return "iPhone"
    default: return platform.isEmpty ? "Gerät" : platform
    }
}

/// German text for a sync error code; unknown codes fall back to `brokerMessage`.
func syncMessage(_ code: String) -> String {
    switch code {
    case "not_configured": return "Synchronisation nicht eingerichtet."
    case "folder_missing": return "Sync-Ordner nicht gefunden – ist er auf diesem Gerät vorhanden und schon synchronisiert?"
    case "folder_not_initialized": return "In diesem Ordner gibt es noch keinen Verbund – auf dem ersten Gerät „Neuen Verbund anlegen“ wählen oder warten, bis der Sync-Dienst den Ordner vollständig geladen hat."
    case "already_configured": return "Dieses Gerät ist schon in einem Verbund – zuerst „Verbund verlassen …“."
    case "not_a_member": return "Dieses Gerät ist noch nicht zugelassen und kann deshalb selbst niemanden zulassen oder entfernen."
    case "unknown_member": return "Gerät nicht gefunden – es ist nicht mehr im Verbund."
    case "vault_unreadable": return "Tresor nicht lesbar – die Synchronisation pausiert, bis der Zugriff wieder erlaubt ist."
    default: return brokerMessage(code)
    }
}

/// JSON numbers arrive as NSNumber; `as? Int` fails for non-integral doubles.
func intValue(_ any: Any?) -> Int? {
    guard let number = any as? NSNumber else { return nil }
    return Int(number.doubleValue.rounded())
}

func parseDate(_ string: String) -> Date? {
    let formatter = ISO8601DateFormatter()
    if let date = formatter.date(from: string) { return date }
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return formatter.date(from: string)
}

func formatClock(_ seconds: Int) -> String {
    let seconds = max(0, seconds)
    return String(format: "%d:%02d", seconds / 60, seconds % 60)
}

func formatDate(_ date: Date?) -> String {
    guard let date else { return "–" }
    return date.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened).locale(Locale(identifier: "de_DE")))
}

/// "vor 5 Minuten", "jetzt" …
func formatRelative(_ date: Date, now: Date = Date()) -> String {
    let formatter = RelativeDateTimeFormatter()
    formatter.locale = Locale(identifier: "de_DE")
    formatter.dateTimeStyle = .named
    return formatter.localizedString(for: min(date, now), relativeTo: now)
}

/// German text for a broker error or result code.
func brokerMessage(_ code: String) -> String {
    switch code {
    case "unreachable": return "Broker nicht erreichbar."
    case "vault_unreadable": return "Zugriff nicht erlaubt – der Tresor bleibt unlesbar."
    case "invalid_entry": return "Eintrag ungültig – bitte Pflichtfelder und Werte prüfen."
    case "unknown_plugin": return "Unbekanntes Plugin."
    case "invalid_totp": return "2FA-Schlüssel ungültig – erwartet wird eine otpauth://-Adresse oder Base32."
    case "keychain_failed": return "Zugriff auf den Schlüsselbund fehlgeschlagen."
    case "unknown_entry": return "Eintrag nicht gefunden."
    case "invalid_name": return "Name ungültig."
    case "invalid_host": return "Tailscale-Adresse ungültig – erwartet wird ein Name wie „mac.tailnet.ts.net“."
    case "invalid_port": return "Port ungültig – erlaubt sind 1 bis 65535."
    case "invalid_ntfy_topic": return "ntfy-Thema ungültig – 8 bis 64 Zeichen aus Buchstaben, Ziffern, „-“ und „_“, oder leer für „ntfy aus“."
    case "invalid_team_id": return "Team-ID ungültig – 10 Zeichen aus Großbuchstaben und Ziffern."
    case "invalid_key_id": return "Schlüssel-ID ungültig – 10 Zeichen aus Großbuchstaben und Ziffern."
    case "invalid_apns_key": return "APNs-Schlüssel ungültig – erwartet wird die .p8-Datei von Apple (EC P-256)."
    case "invalid_topic": return "Topic ungültig – erwartet wird die Bundle-ID der App, z. B. „de.finksmart.finksafe.ios“."
    case "unknown_device": return "iPhone nicht gefunden – die Kopplung besteht nicht mehr."
    case "invalid_ntfy_server": return "ntfy-Server ungültig – erwartet wird eine https://-Adresse."
    case "not_pending": return "Die Anfrage ist nicht mehr offen – schon entschieden oder abgelaufen."
    case "push_failed": return "Testnachricht fehlgeschlagen."
    case "unknown_credential": return "Passkey nicht gefunden."
    case "invalid_duration": return "Ungültige Dauer der Freigabe."
    case "no_registration_flow": return "Dieses Plugin kann keine Passkeys registrieren."
    case "login_failed": return "Anmeldung bei der Seite fehlgeschlagen."
    case "registration_failed": return "Passkey-Registrierung fehlgeschlagen."
    case "invalid_request": return "Ungültige Anfrage."
    case "not_configured": return "Nicht eingerichtet – Zugangsdaten fehlen."
    case "unavailable": return "Seite nicht erreichbar oder unerwartete Antwort."
    case "invalid_credentials": return "Zugangsdaten falsch."
    case "expired": return "Freigabe abgelaufen."
    case "not_granted": return "Eintrag nicht freigegeben."
    case "unknown_command": return "Befehl nicht gefunden – er ist schon vergessen."
    case "not_command": return "Das ist keine Befehlsanfrage."
    case "emergency_stop": return emergencyGrantHint
    default: return "Fehler (\(code))."
    }
}
