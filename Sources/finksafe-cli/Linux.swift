// finksafe-cli on Linux (ADR 0005): talks to the broker's admin socket. The Unix group finksafe-admin is the gate,
// so there is no password; secrets are never taken from the command line (hidden prompt or --stdin).
#if os(Linux)
import Foundation
import Glibc

let linuxUsage = """
finksafe-cli – Finksafe auf Linux verwalten. Die Verwaltung ist nur für root und Mitglieder der Gruppe finksafe-admin;
Agenten laufen unter anderen Benutzern und nutzen den MCP-Server oder run/toolbox, jeweils mit ihrem Agentenschlüssel.
Geheimnisse nie als Argument: verdeckte Eingabe oder --stdin (eine Zeile je Geheimnis).

\(commandsUsage)
      Befehle laufen als Dienstbenutzer finksafe, nicht als Benutzer des Agenten.

  finksafe-cli status
  finksafe-cli entry list
  finksafe-cli entry show <id>               nicht geheime Felder; Geheimnisse als ••••
  finksafe-cli entry add <plugin> --name N [--field schlüssel=wert …] [--secret schlüssel …] [--stdin]
  finksafe-cli entry edit <id> [--name N] [--field schlüssel=wert …] [--secret schlüssel …] [--clear schlüssel …] [--stdin]
  finksafe-cli entry delete <id> [--yes]
  finksafe-cli key list
  finksafe-cli key create <name> [--entries id1,id2]   zeigt den Agentenschlüssel EINMAL
  finksafe-cli key revoke <id>
  finksafe-cli requests                      offene Anfragen von Agenten
  finksafe-cli approve <anfrage-id> [--minutes 5..60]
  finksafe-cli approve <anfrage-id> [--remember] [--yes]   Befehl bestätigen (zeigt ihn, fragt nach); --remember merkt ihn
  finksafe-cli deny <anfrage-id>
  finksafe-cli grants | lock                 laufende Freigaben anzeigen | alle beenden
  finksafe-cli commands <eintrag>            gemerkte Befehle eines Eintrags (laufen ohne Rückfrage)
  finksafe-cli commands forget <eintrag> <id>
  finksafe-cli log [--commands] [--limit N]  Protokoll (--commands: nur Befehle); auch: audit

  finksafe-cli notaus                        Not-Aus: Zustand, auslösendes Gerät, Instanzen des Verbunds
  finksafe-cli notaus trigger [--yes]        Not-Aus für alle Instanzen: sperrt alles, bis ihn ein Mensch aufhebt
  finksafe-cli notaus lift [--yes]           Not-Aus für alle Instanzen aufheben (danach gesperrt wie nach einem Neustart)

  finksafe-cli remote status | setup [--host <rechner>.ts.net] [--port 47124] [--ntfy-server URL] [--ntfy-topic THEMA]
                                     [--ntfy-token | --clear-ntfy-token] [--no-serve]
  finksafe-cli remote enroll | pair | test-push | disable
  finksafe-cli remote apns --team-id T --key-id K --key-file AuthKey_K.p8 [--topic de.finksmart.finksafe.ios]
  finksafe-cli remote delete-passkey <id> | delete-device <id>

  finksafe-cli sync status | create <ordner> [--name N] | join <ordner> [--name N] | approve <id> | remove <id> | now | leave

  --stdin                  Geheimnisse (und ntfy-Token) zeilenweise von stdin statt verdeckt vom Terminal
  FINKSAFE_ADMIN_SOCKET    Admin-Socket des Brokers (Standard /run/finksafe/admin.sock)
  FINKSAFE_BROKER          Anfrageport für run/toolbox (Standard 127.0.0.1:47123)
  FINKSAFE_AGENT_KEY       Agentenschlüssel (run/toolbox): Name im Protokoll bestätigt; gibt Einträge für gemerkte Befehle frei
  FINKSAFE_AGENT_NAME      Name im Protokoll ohne Schlüssel (nicht bestätigt)
"""

let adminSocketPath = ProcessInfo.processInfo.environment["FINKSAFE_ADMIN_SOCKET"] ?? "/run/finksafe/admin.sock"

func noAccess() -> Never {
    let user = ProcessInfo.processInfo.environment["SUDO_USER"] ?? ProcessInfo.processInfo.environment["USER"] ?? "<benutzer>"
    fail("Kein Zugriff auf Finksafe – nur root und Mitglieder der Gruppe finksafe-admin (sudo usermod -aG finksafe-admin \(user), danach neu anmelden).")
}

// MARK: admin socket

/// One JSON line out, one back.
func call(_ message: [String: Any], timeout: Int = 60) -> [String: Any] {
    guard var data = try? JSONSerialization.data(withJSONObject: message) else { fail("interner Fehler") }
    data.append(0x0A)
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    let path = Array(adminSocketPath.utf8)
    guard path.count < MemoryLayout.size(ofValue: address.sun_path) else { fail("FINKSAFE_ADMIN_SOCKET ist zu lang", code: 64) }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
    let fd = socket(AF_UNIX, Int32(SOCK_STREAM.rawValue) | Int32(SOCK_CLOEXEC.rawValue), 0)
    guard fd >= 0 else { fail("Socket fehlgeschlagen") }
    defer { close(fd) }
    var wait = timeval(tv_sec: timeout, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    guard connected == 0 else {
        if errno == EACCES || errno == EPERM { noAccess() }
        fail("Finksafe läuft nicht (kein Admin-Socket unter \(adminSocketPath)) – systemctl status finksafe")
    }
    let sent = data.withUnsafeBytes { buffer -> Bool in
        var offset = 0
        while offset < buffer.count {
            let count = send(fd, buffer.baseAddress! + offset, buffer.count - offset, Int32(MSG_NOSIGNAL))
            guard count > 0 else { return false }
            offset += count
        }
        return true
    }
    var reply = Data()
    var buffer = [UInt8](repeating: 0, count: 65536)
    while !reply.contains(0x0A) {
        let count = recv(fd, &buffer, buffer.count, 0)
        guard count > 0 else { break }
        reply.append(contentsOf: buffer[0..<count])
    }
    guard let line = reply.split(separator: 0x0A).first,
          let answer = (try? JSONSerialization.jsonObject(with: Data(line))) as? [String: Any] else {
        fail(sent ? "keine Antwort vom Broker" : "Senden fehlgeschlagen")
    }
    if answer["error"] as? String == "forbidden" { noAccess() }
    return answer
}

/// A control op; fails with a readable message when the broker says no.
@discardableResult
func op(_ name: String, _ params: [String: Any] = [:], timeout: Int = 60) -> [String: Any] {
    var request = params
    request["op"] = name
    let answer = call(request, timeout: timeout)
    if answer["ok"] as? Bool == false { fail(message(for: answer["error"] as? String ?? "?", detail: answer["detail"] as? String)) }
    return answer
}

/// A `remote …`/`sync …` action; the admin socket replaces the macOS password.
func admin(_ action: String, _ params: [String: Any] = [:], timeout: Int = 60) -> [String: Any] {
    var request = params
    request["op"] = "remote_admin"
    request["action"] = action
    let answer = call(request, timeout: timeout)
    switch answer["status"] as? String {
    case "ok": return answer
    case let code?: fail(message(for: code, detail: answer["detail"] as? String))
    default: fail("unerwartete Antwort")
    }
}

func linuxMessage(for code: String) -> String? {
    switch code {
    case "vault_unreadable": "Tresor nicht lesbar – passt der Schlüssel (/etc/finksafe/vault-key.cred) zur Tresordatei?"
    case "not_allowed": "Das geht über finksafe-cli nicht."
    case "unknown_plugin": "Unbekanntes Plugin – finksafe-cli plugins"
    case "unknown_entry": "Unbekannter Eintrag – finksafe-cli entry list"
    case "invalid_entry": "Ungültiger Eintrag (Name 1–80 Zeichen, alle Pflichtfelder ausgefüllt?)."
    case "invalid_totp": "Ungültiger 2FA-Schlüssel (Base32-Geheimnis oder otpauth://-Link)."
    case "invalid_name": "Ungültiger Name (1–60 Zeichen)."
    case "not_pending": "Diese Anfrage ist nicht mehr offen – finksafe-cli requests"
    case "invalid_duration": "Ungültige Dauer (--minutes 5 bis 60)."
    case "keychain_failed": "Tresor konnte nicht gespeichert werden (Platte voll oder /var/lib/finksafe nicht beschreibbar?)."
    case "bad_request": "Ungültige Anfrage."
    case "invalid_request": "Ungültige Anfrage."
    default: nil
    }
}

// MARK: input

/// Terminal state to restore when Ctrl-C hits a hidden prompt.
private var hiddenTerminal: (fd: Int32, state: termios)?

/// A secret: hidden from the terminal, or one line of stdin with --stdin. Never an argument.
func secret(_ prompt: String) -> String {
    if passwordFromStdin {
        guard let line = readLine(strippingNewline: true), !line.isEmpty else { fail("stdin endet vor der Eingabe", code: 64) }
        return line
    }
    let tty = open("/dev/tty", O_RDWR | O_CLOEXEC)
    guard tty >= 0 else { fail("braucht ein Terminal für die verdeckte Eingabe (oder --stdin)", code: 64) }
    defer { close(tty) }
    var saved = termios()
    guard tcgetattr(tty, &saved) == 0 else { fail("braucht ein Terminal für die verdeckte Eingabe (oder --stdin)", code: 64) }
    var silent = saved
    silent.c_lflag &= ~tcflag_t(ECHO)
    hiddenTerminal = (tty, saved)
    let restore: @convention(c) (Int32) -> Void = { _ in
        if var terminal = hiddenTerminal { tcsetattr(terminal.fd, TCSAFLUSH, &terminal.state) }
        _exit(130)
    }
    signal(SIGINT, restore)
    signal(SIGTERM, restore)
    _ = prompt.withCString { write(tty, $0, strlen($0)) }
    tcsetattr(tty, TCSAFLUSH, &silent)
    var bytes: [UInt8] = []
    var byte: UInt8 = 0
    while read(tty, &byte, 1) == 1, byte != 0x0A {
        if bytes.count < 65536 { bytes.append(byte) }
    }
    tcsetattr(tty, TCSAFLUSH, &saved)
    hiddenTerminal = nil
    signal(SIGINT, SIG_DFL)
    signal(SIGTERM, SIG_DFL)
    _ = write(tty, "\n", 1)
    defer { for index in bytes.indices { bytes[index] = 0 } }
    if bytes.last == 0x0D { bytes.removeLast() }
    guard !bytes.isEmpty else { fail("keine Eingabe", code: 64) }
    return String(decoding: bytes, as: UTF8.self)
}

func confirm(_ question: String) -> Bool {
    guard isatty(0) == 1 else { return false }
    print("\(question) [j/N] ", terminator: "")
    return ["j", "ja", "y", "yes"].contains(readLine()?.lowercased() ?? "")
}

// MARK: management (what the Mac app does by GUI)

let managementCommands: Set<String> = ["status", "entry", "key", "requests", "approve", "deny", "grants", "lock", "audit", "plugins", "notaus"]

private func string(_ value: Any?) -> String { value as? String ?? "?" }

private func minutes(_ seconds: Any?) -> String {
    let total = (seconds as? NSNumber)?.intValue ?? 0
    return total >= 60 ? "\(total / 60) min \(total % 60) s" : "\(total) s"
}

private func statusReply() -> [String: Any] { op("status") }

private func plugins(_ status: [String: Any]) -> [String: [String: Any]] {
    Dictionary((status["plugins"] as? [[String: Any]] ?? []).map { (string($0["id"]), $0) }, uniquingKeysWith: { first, _ in first })
}

private func entry(_ id: String, in status: [String: Any]) -> [String: Any] {
    guard let found = (status["entries"] as? [[String: Any]] ?? []).first(where: { string($0["id"]) == id }) else {
        fail("Unbekannter Eintrag „\(id)“ – finksafe-cli entry list")
    }
    return found
}

func runManagement() {
    let command = arguments.removeFirst()
    switch command {
    case "status": printStatus()
    case "entry": entryCommand()
    case "key": keyCommand()
    case "requests": printRequests(statusReply())
    case "approve", "deny":
        let minutes = value("--minutes")
        let remember = flag("--remember")
        let yes = flag("--yes")
        guard let id = arguments.first, arguments.count == 1 else { fail("\(command) <anfrage-id> – die id zeigt finksafe-cli requests", code: 64) }
        guard command == "approve" || (minutes == nil && !remember) else { fail("--minutes und --remember nur bei approve", code: 64) }
        let request = (statusReply()["pending_requests"] as? [[String: Any]] ?? []).first { string($0["id"]) == id }
        if command == "approve", let request, let shown = request["command"] as? [String: Any] {
            // A command is confirmed exactly as it will run.
            guard minutes == nil else { fail("--minutes gilt nicht für Befehle (--remember merkt ihn für den Eintrag)", code: 64) }
            printCommandRequest(request, shown)
            guard yes || confirm(remember ? "Ausführen und für „\(string(shown["entry_name"]))“ merken?" : "Einmal ausführen?") else {
                fail("abgebrochen (ohne Terminal: --yes)", code: 1)
            }
            op("command_approve", ["request": id, "remember": remember])
            print(remember ? "✓ Bestätigt und gemerkt – läuft künftig ohne Rückfrage, solange der Eintrag freigegeben ist" : "✓ Einmal bestätigt")
            return
        }
        guard !remember else { fail("--remember nur für Befehle", code: 64) }
        var params: [String: Any] = ["id": id]
        if command == "approve", let minutes {
            guard let number = Int(minutes), (5...60).contains(number) else { fail("--minutes 5 bis 60", code: 64) }
            params["minutes"] = number
        }
        op(command == "approve" ? "approve_request" : "deny_request", params)
        print(command == "approve" ? "✓ Freigegeben\(params["minutes"].map { " für \($0) Minuten" } ?? "")" : "✓ Abgelehnt")
    case "grants": printGrants(statusReply())
    case "lock":
        op("lock")
        print("✓ Alle Freigaben beendet")
    case "audit": logCommand()
    case "notaus": emergencyCommand()
    case "plugins":
        for plugin in (statusReply()["plugins"] as? [[String: Any]] ?? []) {
            print("\(string(plugin["id"]))  \(string(plugin["name"]))")
            for field in plugin["fields"] as? [[String: Any]] ?? [] {
                let required = field["required"] as? Bool == true ? ", Pflicht" : ""
                print("    \(string(field["key"]))  (\(string(field["type"]))\(required))  \(string(field["label"]))")
            }
        }
    default:
        fail("unbekannter Befehl „\(command)“ – finksafe-cli --help", code: 64)
    }
}

private func printStatus() {
    let status = statusReply()
    let entries = status["entries"] as? [[String: Any]] ?? []
    let keys = status["agent_keys"] as? [[String: Any]] ?? []
    let pluginCount = plugins(status).count
    print("Finksafe: Tresor \(string(status["vault"]) == "ok" ? "lesbar" : "NICHT lesbar")  ·  \(pluginCount) \(pluginCount == 1 ? "Plugin" : "Plugins")  ·  \(entries.count) \(entries.count == 1 ? "Eintrag" : "Einträge")  ·  \(keys.count) Agentenschlüssel")
    printGrants(status)
    let pending = status["pending_requests"] as? [[String: Any]] ?? []
    print("Offene Anfragen: \(pending.isEmpty ? "keine" : "\(pending.count) – finksafe-cli requests")")
    if let remote = status["remote"] as? [String: Any] {
        let passkeys = (remote["credentials"] as? [Any])?.count ?? 0
        let devices = (remote["devices"] as? [Any])?.count ?? 0
        print("Fernfreigabe: \(string(remote["origin"]))  (\(passkeys) Passkeys, \(devices) iPhones)")
    } else {
        print("Fernfreigabe: nicht eingerichtet – Freigaben nur mit finksafe-cli approve (oder finksafe-cli remote setup)")
    }
    syncSummary(status["sync"] as? [String: Any])
    print(emergencyLine(status["notaus"] as? [String: Any]))
    if let last = status["last_activity"] as? [String: Any] {
        print("Zuletzt: \(string(last["label"])) (vor \((last["seconds_ago"] as? NSNumber)?.intValue ?? 0) s)")
    }
}

private func emergencyCommand() {
    let yes = flag("--yes")
    let sub = arguments.isEmpty ? "status" : arguments.removeFirst()
    guard arguments.isEmpty else { fail("unbekannte Option: \(arguments[0])", code: 64) }
    switch sub {
    case "status":
        printEmergency(statusReply()["notaus"] as? [String: Any])
    case "trigger":
        let current = statusReply()["notaus"] as? [String: Any]
        if current?["active"] as? Bool == true {
            print("Not-Aus ist schon aktiv – nichts geändert.")
            return printEmergency(current)
        }
        guard yes || confirm("Not-Aus auslösen? Alle Freigaben auf allen Instanzen enden, bis ein Mensch ihn aufhebt.") else {
            fail("abgebrochen (ohne Terminal: --yes)", code: 1)
        }
        let answer = op("notaus_trigger")
        print("✓ Not-Aus ausgelöst")
        printEmergency(answer["notaus"] as? [String: Any])
    case "lift":
        let current = statusReply()["notaus"] as? [String: Any]
        guard current?["active"] as? Bool == true else {
            print("Not-Aus ist nicht aktiv – nichts geändert.")
            return printEmergency(current)
        }
        guard yes || confirm("Not-Aus für alle Instanzen aufheben? Danach ist alles gesperrt wie nach einem Neustart.") else {
            fail("abgebrochen (ohne Terminal: --yes)", code: 1)
        }
        let answer = op("notaus_lift")
        print("✓ Not-Aus aufgehoben")
        printEmergency(answer["notaus"] as? [String: Any])
    default:
        fail("unbekannter Befehl „notaus \(sub)“ – finksafe-cli --help", code: 64)
    }
}

private func printGrants(_ status: [String: Any]) {
    let grants = status["grants"] as? [[String: Any]] ?? []
    guard !grants.isEmpty else { return print("Freigaben: keine (gesperrt)") }
    print("Freigaben:")
    for grant in grants {
        let entries = (grant["entries"] as? [String]).map { $0.joined(separator: ", ") } ?? "alle Einträge"
        print("    \(entries)  noch \(minutes(grant["remaining"]))  (\(string(grant["source"])))")
    }
}

private func printCommandRequest(_ request: [String: Any], _ command: [String: Any]) {
    let agent = request["agent"] as? [String: Any] ?? [:]
    let verified = agent["verified"] as? Bool == true ? "" : " (Name nicht bestätigt)"
    print("\(string(request["id"]))  \(string(agent["name"]))\(verified) möchte einen Befehl mit „\(string(command["entry_name"]))“ ausführen:")
    print("    \(shellLine(command["argv_display"] as? [String] ?? []))")
    var secret: [String] = []
    if let keys = command["env_keys"] as? [String], !keys.isEmpty { secret.append("Umgebung \(keys.joined(separator: ", "))") }
    if command["stdin"] as? Bool == true { secret.append("stdin") }
    if let files = command["files"] as? [String], !files.isEmpty { secret.append("Dateien \(files.joined(separator: ", "))") }
    if !secret.isEmpty { print("    Anmeldung über: \(secret.joined(separator: " · "))") }
    if let tool = command["tool"] as? String { print("    Werkzeug: \(tool)") }
    if let cwd = command["cwd"] as? String { print("    Verzeichnis: \(cwd)") }
    for risk in command["risks"] as? [[String: Any]] ?? [] { print("    ⚠ \(string(risk["text"]))") }
    if let persists = command["persists"] as? String { print("    ⚠ Speichert die Anmeldung in \(persists) – dort kann ein Agent sie lesen") }
    if let reason = request["reason"] as? String, !reason.isEmpty { print("    Grund: \(reason)") }
    print("    Läuft als Dienstbenutzer finksafe.")
}

private func printRequests(_ status: [String: Any]) {
    let pending = status["pending_requests"] as? [[String: Any]] ?? []
    guard !pending.isEmpty else { return print("Keine offenen Anfragen.") }
    for request in pending {
        let id = string(request["id"])
        if let command = request["command"] as? [String: Any] {
            printCommandRequest(request, command)
            print("    läuft ab in \(minutes(request["expires_in"]))  →  finksafe-cli approve \(id) [--remember] | deny \(id)")
            continue
        }
        let agent = request["agent"] as? [String: Any] ?? [:]
        let verified = agent["verified"] as? Bool == true ? "" : " (Name nicht bestätigt)"
        let names = (request["entry_names"] as? [String] ?? []).joined(separator: ", ")
        print("\(id)  \(string(agent["name"]))\(verified) möchte \(names) für \((request["minutes"] as? NSNumber)?.intValue ?? 0) min")
        if let reason = request["reason"] as? String, !reason.isEmpty { print("    Grund: \(reason)") }
        print("    läuft ab in \(minutes(request["expires_in"]))  →  finksafe-cli approve \(id) | deny \(id)")
    }
}

private func keyCommand() {
    let sub = arguments.isEmpty ? "list" : arguments.removeFirst()
    switch sub {
    case "list":
        let keys = statusReply()["agent_keys"] as? [[String: Any]] ?? []
        guard !keys.isEmpty else { return print("Keine Agentenschlüssel – finksafe-cli key create <name>") }
        for key in keys {
            let scope = (key["entries"] as? [String]).map { $0.joined(separator: ", ") } ?? "alle Einträge"
            print("\(string(key["id"]))  \(string(key["name"]))  (\(scope), seit \(string(key["created"])))")
        }
    case "create":
        let scope = value("--entries").map { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } }
        guard let name = arguments.first, arguments.count == 1 else { fail("key create <name> [--entries id1,id2]", code: 64) }
        var params: [String: Any] = ["name": name]
        if let scope { params["entries"] = scope }
        let answer = op("create_agent_key", params)
        print("✓ Agentenschlüssel „\(name)“ angelegt (id \(string(answer["key_id"])))")
        print("  Schlüssel – wird nur jetzt angezeigt, in der MCP-Konfiguration des Agenten als FINKSAFE_AGENT_KEY hinterlegen:")
        print("  \(string(answer["key"]))")
    case "revoke":
        guard let id = arguments.first, arguments.count == 1 else { fail("key revoke <id> – die id zeigt finksafe-cli key list", code: 64) }
        let before = statusReply()["agent_keys"] as? [[String: Any]] ?? []
        guard before.contains(where: { string($0["id"]) == id }) else { fail("Unbekannter Schlüssel „\(id)“ – finksafe-cli key list") }
        op("revoke_agent_key", ["id": id])
        print("✓ Agentenschlüssel widerrufen")
    default:
        fail("unbekannter Befehl „key \(sub)“ – finksafe-cli --help", code: 64)
    }
}

private func entryCommand() {
    let sub = arguments.isEmpty ? "list" : arguments.removeFirst()
    switch sub {
    case "list":
        let entries = statusReply()["entries"] as? [[String: Any]] ?? []
        guard !entries.isEmpty else { return print("Keine Einträge – finksafe-cli entry add <plugin> --name N") }
        for item in entries {
            print("\(string(item["id"]))  \(string(item["name"]))  (\(string(item["plugin"])))\(item["granted"] as? Bool == true ? "  freigegeben" : "")")
        }
    case "show":
        guard let id = arguments.first, arguments.count == 1 else { fail("entry show <id>", code: 64) }
        let status = statusReply()
        let item = entry(id, in: status)
        let plugin = plugins(status)[string(item["plugin"])]
        print("\(string(item["name"]))  (id \(id), \(string(plugin?["name"] ?? item["plugin"])))")
        let values = item["values"] as? [String: Any] ?? [:]
        let secrets = item["secrets"] as? [String: Any] ?? [:]
        let passkeys = item["passkeys"] as? [String: Any] ?? [:]
        for field in plugin?["fields"] as? [[String: Any]] ?? [] {
            let key = string(field["key"])
            let shown: String
            switch string(field["type"]) {
            case "secret", "totp": shown = secrets[key] as? Bool == true ? "••••" : "–"
            case "passkey": shown = (passkeys[key] as? [String: Any]).map { "Passkey für \(string($0["rp_id"]))" } ?? "–"
            default: shown = values[key] as? String ?? "–"
            }
            print("    \(string(field["label"])): \(shown)")
        }
    case "add":
        guard let plugin = arguments.first, !plugin.hasPrefix("-") else { fail("entry add <plugin> --name N … – Plugins: finksafe-cli plugins", code: 64) }
        arguments.removeFirst()
        saveEntry(plugin: plugin, existing: nil)
    case "edit":
        guard let id = arguments.first, !id.hasPrefix("-") else { fail("entry edit <id> [--name N] [--field k=v] [--secret k] [--clear k]", code: 64) }
        arguments.removeFirst()
        let existing = entry(id, in: statusReply())
        saveEntry(plugin: string(existing["plugin"]), existing: existing)
    case "delete":
        let yes = flag("--yes")
        guard let id = arguments.first, arguments.count == 1 else { fail("entry delete <id> [--yes]", code: 64) }
        let existing = entry(id, in: statusReply())
        guard yes || confirm("Eintrag „\(string(existing["name"]))“ löschen?") else { fail("abgebrochen (ohne Terminal: --yes)", code: 1) }
        op("delete_entry", ["id": id])
        print("✓ Eintrag gelöscht")
    default:
        fail("unbekannter Befehl „entry \(sub)“ – finksafe-cli --help", code: 64)
    }
}

private func repeated(_ name: String) -> [String] {
    var found: [String] = []
    while let item = value(name) { found.append(item) }
    return found
}

private func saveEntry(plugin pluginID: String, existing: [String: Any]?) {
    let name = value("--name") ?? existing.map { string($0["name"]) }
    let assignments = repeated("--field")
    var secretKeys = repeated("--secret")
    let clears = repeated("--clear")
    guard arguments.isEmpty else { fail("unbekannte Option: \(arguments[0]) – Geheimnisse nie als Argument, sondern mit --secret", code: 64) }
    guard let name, !name.isEmpty else { fail("--name fehlt", code: 64) }
    guard let plugin = plugins(statusReply())[pluginID] else { fail("Unbekanntes Plugin „\(pluginID)“ – finksafe-cli plugins") }
    let fields = plugin["fields"] as? [[String: Any]] ?? []
    func field(_ key: String) -> [String: Any] {
        guard let found = fields.first(where: { string($0["key"]) == key }) else {
            fail("Feld „\(key)“ gibt es bei \(string(plugin["name"])) nicht – finksafe-cli plugins", code: 64)
        }
        return found
    }
    func isSecret(_ field: [String: Any]) -> Bool { ["secret", "totp"].contains(string(field["type"])) }

    var values: [String: Any] = [:]
    for assignment in assignments {
        guard let equals = assignment.firstIndex(of: "=") else { fail("--field schlüssel=wert", code: 64) }
        let key = String(assignment[..<equals])
        let target = field(key)
        guard !isSecret(target) else {
            fail("„\(string(target["label"]))“ ist geheim und gehört nicht in die Kommandozeile: --secret \(key) (verdeckte Eingabe) oder --stdin", code: 64)
        }
        guard string(target["type"]) != "passkey" else { fail("Passkeys legt Finksafe selbst an, nicht per --field", code: 64) }
        values[key] = String(assignment[assignment.index(after: equals)...])
    }
    if existing == nil {
        for item in fields where item["required"] as? Bool == true && !(item["default"] is String) {
            let key = string(item["key"])
            if isSecret(item) {
                if !secretKeys.contains(key) { secretKeys.append(key) }
            } else if string(item["type"]) != "passkey", (values[key] as? String ?? "").isEmpty {
                fail("Pflichtfeld „\(string(item["label"]))“ fehlt: --field \(key)=…", code: 64)
            }
        }
    }
    for key in secretKeys {
        let target = field(key)
        guard isSecret(target) else { fail("„\(string(target["label"]))“ ist nicht geheim: --field \(key)=…", code: 64) }
        values[key] = secret("\(string(target["label"])): ")
    }
    for key in clears {
        guard string(field(key)["type"]) != "passkey" else { fail("Passkeys löscht finksafe-cli nicht", code: 64) }
        values[key] = NSNull()
    }
    var input: [String: Any] = ["name": name, "plugin": pluginID, "values": values]
    if let existing { input["id"] = existing["id"] }
    let answer = op("save_entry", ["entry": input])
    print("✓ Eintrag „\(name)“ \(existing == nil ? "angelegt" : "gespeichert") (id \(string(answer["saved_id"])))")
}
#endif
