// finksafe-cli: commands through Finksafe for agents (run, toolbox – request channel like the MCP server), and for the
// human: remembered commands, audit log, Fernfreigabe and sync from a terminal (e.g. over SSH, nobody at the Mac).
// macOS: changes and logs need the macOS login password (remote_admin). Linux: talks to the broker's admin socket
// (Unix group finksafe-admin) and also manages entries, keys and approvals.
#if canImport(CoreImage)
import CoreImage
#endif
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)

#if os(Linux)
let usage = linuxUsage
#else
let usage = """
finksafe-cli – Finksafe im Terminal: Befehle für Agenten, gemerkte Befehle und Protokoll, Fernfreigabe einrichten
(z. B. per SSH, wenn niemand für Touch ID am Mac ist), Synchronisation. Finksafe muss laufen.
Verwaltung (alles außer run, toolbox, remote status, sync status) fragt nach deinem macOS-Anmeldepasswort; nach 3
Fehlversuchen ist das bis zum nächsten Start der App gesperrt. Gib das Passwort nur in einem eigenen Terminal ein, nie
in einer Agentensitzung.

\(commandsUsage)

  finksafe-cli commands <eintrag>           gemerkte Befehle eines Eintrags (laufen ohne Rückfrage)
  finksafe-cli commands forget <eintrag> <id>    gemerkten Befehl vergessen – danach fragt Finksafe wieder
  finksafe-cli log [--commands] [--limit N] Protokoll (--commands: nur Befehle; Standard 50 Einträge)

  finksafe-cli remote status
  finksafe-cli remote setup [--host <mac>.ts.net] [--port 47124] [--ntfy-server URL] [--ntfy-topic THEMA]
                            [--ntfy-token | --clear-ntfy-token] [--no-serve]
  finksafe-cli remote enroll                Link + QR-Code, um einen Passkey anzulegen (10 Minuten, einmal)
  finksafe-cli remote test-push
  finksafe-cli remote delete-passkey <id>
  finksafe-cli remote pair                  QR-Code, um die iPhone-App zu koppeln (10 Minuten, einmal)
  finksafe-cli remote apns --team-id T --key-id K --key-file AuthKey_K.p8 [--topic de.finksmart.finksafe.ios]
  finksafe-cli remote delete-device <id>
  finksafe-cli remote disable

  finksafe-cli sync status                  Tresor-Synchronisation: Geräte, Beitrittsanfragen, letzter Abgleich
  finksafe-cli sync create <ordner> [--name N]   neuen Verbund im Sync-Ordner anlegen (iCloud Drive, Syncthing …)
  finksafe-cli sync join <ordner> [--name N]     Beitritt anfragen; zeigt den Prüfcode zum Vergleichen
  finksafe-cli sync approve <id>            Beitritt zulassen – nur nach Vergleich des Prüfcodes
  finksafe-cli sync remove <id>             Gerät entfernen (neuer Tresorschlüssel) bzw. Anfrage ablehnen
  finksafe-cli sync now | leave

  finksafe-cli notaus                       Not-Aus: Zustand und Instanzen (ohne Passwort); auslösen und aufheben in der App

  --password-stdin   Passwort (und ggf. ntfy-Token) zeilenweise von stdin statt vom Terminal
  FINKSAFE_BROKER    host:port des Brokers (Standard 127.0.0.1:47123; Agentenlaufzeit gateway:47123)
  FINKSAFE_AGENT_KEY Agentenschlüssel (run/toolbox): Name im Protokoll bestätigt; gibt Einträge für gemerkte Befehle frei
  FINKSAFE_AGENT_NAME  Name im Protokoll ohne Schlüssel (nicht bestätigt)
"""
#endif

func fail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("finksafe-cli: \(message)\n".utf8))
    exit(code)
}

var arguments = Array(CommandLine.arguments.dropFirst())
/// Everything after the first `--`: the command of `finksafe-cli run`, never read as options.
let commandArgv: [String]? = arguments.firstIndex(of: "--").map { Array(arguments[($0 + 1)...]) }
if let dash = arguments.firstIndex(of: "--") { arguments.removeSubrange(dash...) }
if arguments.isEmpty || arguments.contains("--help") || arguments.contains("-h") { print(usage); exit(0) }
/// Agent commands have their own options (run --stdin) and never take a password.
let agentCommand = ["run", "toolbox"].contains(arguments[0])

func flag(_ name: String) -> Bool {
    guard let index = arguments.firstIndex(of: name) else { return false }
    arguments.remove(at: index)
    return true
}

func value(_ name: String) -> String? {
    guard let index = arguments.firstIndex(of: name) else { return nil }
    guard index + 1 < arguments.count else { fail("\(name) braucht einen Wert", code: 64) }
    let found = arguments[index + 1]
    arguments.removeSubrange(index...(index + 1))
    return found
}

#if os(Linux)
let passwordFromStdin = agentCommand ? false : [flag("--password-stdin"), flag("--stdin")].contains(true)
#else
let passwordFromStdin = agentCommand ? false : flag("--password-stdin")
#endif

#if !os(Linux)
// MARK: broker

/// Request channel as the human at this terminal (remote_admin, status queries).
func call(_ message: [String: Any], timeout: Int = 60) -> [String: Any] {
    brokerRequest(message, agent: ["client": "finksafe-cli", "name": "finksafe-cli (Terminal)", "pid": Int(getpid())], timeout: timeout)
}

// MARK: input

func secret(_ prompt: String) -> String {
    if passwordFromStdin {
        guard let line = readLine(strippingNewline: true), !line.isEmpty else { fail("stdin endet vor der Eingabe", code: 64) }
        return line
    }
    var buffer = [CChar](repeating: 0, count: 1024)
    defer { buffer.withUnsafeMutableBytes { _ = memset($0.baseAddress, 0, $0.count) } }
    guard let result = readpassphrase(prompt, &buffer, buffer.count, RPP_REQUIRE_TTY) else {
        fail("braucht ein Terminal für die Passworteingabe (oder --password-stdin)", code: 64)
    }
    return String(cString: result)
}

func loginPassword() -> String { secret("macOS-Passwort für \(NSUserName()): ") }

func wrongPassword(_ left: Int) -> String {
    switch left {
    case 0: "Passwort falsch – gesperrt bis zum nächsten Start der App."
    case 1: "Passwort falsch (noch 1 Versuch)."
    default: "Passwort falsch (noch \(left) Versuche)."
    }
}

/// Calls a password-gated action and handles the common answers.
func admin(_ action: String, _ params: [String: Any] = [:], timeout: Int = 60) -> [String: Any] {
    var request = params
    request["op"] = "remote_admin"
    request["action"] = action
    // Read-only queries (nothing secret) need no password; the broker exempts the same set.
    if !["command_list", "audit"].contains(action) { request["password"] = loginPassword() }
    let answer = call(request, timeout: timeout)
    switch answer["status"] as? String {
    case "ok": return answer
    case "denied":
        let left = answer["attempts_left"] as? Int ?? 0
        fail(wrongPassword(left))
    case "blocked": fail("Nach 3 falschen Passwörtern gesperrt – App neu starten (open -a Finksafe nach dem Beenden).")
    case let code?: fail(message(for: code, detail: answer["detail"] as? String))
    default: fail("unerwartete Antwort")
    }
}
#endif

func message(for code: String, detail: String?) -> String {
    #if os(Linux)
    if let text = linuxMessage(for: code) { return text }
    #endif
    return switch code {
    case "invalid_host": "Ungültige Adresse – erwartet z. B. mein-mac.tail1234.ts.net (--host)."
    case "invalid_port": "Ungültiger Port."
    case "invalid_ntfy_server": "Ungültiger ntfy-Server (https://…, http nur für localhost)."
    case "invalid_ntfy_topic": "Ungültiges ntfy-Thema (8–64 Zeichen: A–Z, a–z, 0–9, _ und -)."
    case "not_configured": "Fernfreigabe ist nicht eingerichtet – zuerst: finksafe-cli remote setup"
    case "push_failed": "Push fehlgeschlagen\(detail.map { " (\($0))" } ?? "")."
    case "vault_unreadable": "Tresor nicht lesbar – am Mac „Tresor freigeben …“."
    case "invalid_team_id": "Ungültige Team-ID (10 Zeichen, A–Z und 0–9)."
    case "invalid_key_id": "Ungültige Key-ID (10 Zeichen, A–Z und 0–9)."
    case "invalid_apns_key": "Die .p8-Datei ist kein gültiger APNs-Schlüssel."
    case "invalid_topic": "Ungültiges Topic (Bundle-ID der iPhone-App)."
    case "folder_missing": "Ordner fehlt oder ist nicht erreichbar."
    case "folder_not_initialized": "In diesem Ordner gibt es noch keinen Verbund – zuerst auf einem Gerät: finksafe-cli sync create <ordner>."
    case "folder_in_use": "In diesem Ordner gibt es schon einen Verbund – finksafe-cli sync join <ordner>."
    case "already_configured": "Dieses Gerät ist schon in einem Verbund – zuerst finksafe-cli sync leave."
    case "not_a_member": "Dieses Gerät ist noch nicht zugelassen."
    case "unknown_member": "Unbekanntes Gerät – die id zeigt finksafe-cli sync status."
    case "io_failed": "Der Sync-Ordner ist nicht les- oder schreibbar."
    case "unknown_device": "Unbekanntes Gerät – die id zeigt finksafe-cli remote status."
    case "unknown_entry": "Unbekannter Eintrag – Name oder id wie in der App."
    case "unknown_command": "Unbekannter Befehl – die id zeigt finksafe-cli commands <eintrag>."
    case "invalid_request": "Ungültige Anfrage – ist Finksafe aktuell?"
    case "emergency_stop": "Not-Aus aktiv: Finksafe ist auf allen Instanzen gesperrt, bis ein Mensch ihn aufhebt."
    default: "Fehler: \(code)"
    }
}

// MARK: tailscale

func tailscale(_ arguments: [String]) -> (status: Int32, output: String)? {
    #if os(Linux)
    let candidates = ["/usr/bin/tailscale", "/usr/local/bin/tailscale", "/usr/sbin/tailscale"]
    #else
    let candidates = ["/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
    #endif
    guard let path = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else { return nil }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = arguments
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = pipe
    guard (try? process.run()) != nil else { return nil }
    let output = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (process.terminationStatus, String(decoding: output, as: UTF8.self))
}

func tailscaleHost() -> String? {
    guard let result = tailscale(["status", "--json"]), result.status == 0,
          let json = (try? JSONSerialization.jsonObject(with: Data(result.output.utf8))) as? [String: Any],
          let name = (json["Self"] as? [String: Any])?["DNSName"] as? String, !name.isEmpty else { return nil }
    return name.hasSuffix(".") ? String(name.dropLast()) : name
}

// MARK: QR code (black on white via ANSI colours, two modules per character row)

func printQR(_ text: String) {
    #if os(Linux)
    guard let code = QRCode(text: text) else { return }
    let width = code.size, height = code.size
    func dark(_ x: Int, _ y: Int) -> Bool { code.dark(x, y) }
    #else
    guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return }
    filter.setValue(Data(text.utf8), forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    guard let image = filter.outputImage, let cgImage = CIContext().createCGImage(image, from: image.extent) else { return }
    let width = cgImage.width, height = cgImage.height
    var pixels = [UInt8](repeating: 255, count: width * height)
    guard let context = CGContext(data: &pixels, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width,
                                  space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue) else { return }
    context.draw(cgImage, in: CGRect(x: 0, y: 0, width: width, height: height))
    func dark(_ x: Int, _ y: Int) -> Bool { x >= 0 && y >= 0 && x < width && y < height && pixels[y * width + x] < 128 }
    #endif
    let quiet = 2
    for y in stride(from: -quiet, to: height + quiet, by: 2) {
        var line = "\u{1B}[30;47m"
        for x in -quiet..<(width + quiet) {
            switch (dark(x, y), dark(x, y + 1)) {
            case (true, true): line += "█"
            case (true, false): line += "▀"
            case (false, true): line += "▄"
            case (false, false): line += " "
            }
        }
        print(line + "\u{1B}[0m")
    }
}

// MARK: commands

func syncSummary(_ sync: [String: Any]?) {
    guard let sync else {
        print("Synchronisation: nicht eingerichtet – finksafe-cli sync create <ordner> oder sync join <ordner>")
        return
    }
    print("Synchronisation: \(sync["joined"] as? Bool == true ? "aktiv" : "wartet auf Zulassung")")
    print("  Ordner: \(sync["folder"] as? String ?? "?")")
    print("  Dieses Gerät: \(sync["device_name"] as? String ?? "?")  Prüfcode \(sync["fingerprint"] as? String ?? "?")")
    for member in sync["members"] as? [[String: Any]] ?? [] {
        let me = member["self"] as? Bool == true ? " (dieses)" : ""
        print("    \(member["name"] as? String ?? "?")\(me)  \(member["platform"] as? String ?? "?")  \(member["fingerprint"] as? String ?? "")  zuletzt \(member["last_seen"] as? String ?? "–")  id \(member["id"] as? String ?? "?")")
    }
    let pending = sync["pending"] as? [[String: Any]] ?? []
    if !pending.isEmpty {
        print("  Beitrittsanfragen (Prüfcode mit dem anderen Gerät vergleichen, dann: finksafe-cli sync approve <id>):")
        for member in pending {
            print("    \(member["name"] as? String ?? "?")  \(member["platform"] as? String ?? "?")  Prüfcode \(member["fingerprint"] as? String ?? "?")  id \(member["id"] as? String ?? "?")")
        }
    }
    if let error = sync["last_error"] as? String { print("  Letzter Fehler: \(error)") }
    if let last = sync["last_sync"] as? String { print("  Letzter Abgleich: \(last)") }
}

/// One line for `finksafe-cli status`.
func emergencyLine(_ notaus: [String: Any]?) -> String {
    guard let notaus, notaus["active"] as? Bool == true else { return "Not-Aus: nicht aktiv" }
    return "Not-Aus: AKTIV seit \(notaus["time"] as? String ?? "?") – finksafe-cli notaus"
}

/// `finksafe-cli notaus`: state, who triggered it, and every instance of the Verbund.
func printEmergency(_ notaus: [String: Any]?) {
    guard let notaus else { return print("Not-Aus: unbekannt – ist Finksafe aktuell?") }
    let via = switch notaus["via"] as? String {
    case "app": "App"
    case "iphone": "iPhone"
    case "cli": "Terminal"
    case let other?: other
    default: "?"
    }
    let who = "laut \(notaus["device_name"] as? String ?? "?") über \(via)"
    if notaus["active"] as? Bool == true {
        print("Not-Aus aktiv seit \(notaus["time"] as? String ?? "?"), ausgelöst \(who)")
        print("  Kein Agent kommt an Zugänge, auch nicht mit Agentenschlüssel; Freigeben geht erst nach dem Aufheben.")
    } else if notaus["time"] is String {
        print("Not-Aus: nicht aktiv (zuletzt aufgehoben \(notaus["time"] as? String ?? "?") \(who))")
    } else {
        print("Not-Aus: nicht aktiv")
    }
    let instances = notaus["instances"] as? [[String: Any]] ?? []
    guard !instances.isEmpty else { return print("  Instanzen: nur diese (kein Verbund)") }
    print("  Instanzen:")
    for item in instances {
        let me = item["self"] as? Bool == true ? " (diese)" : ""
        let state = item["confirmed"] as? Bool == true ? "bestätigt \(item["confirmed_at"] as? String ?? "")" : "noch nicht erreicht"
        let origin = (item["origin"] as? String).map { "  \($0)" } ?? ""
        print("    \(item["name"] as? String ?? "?")\(me)  \(item["platform"] as? String ?? "?")  \(state)  zuletzt abgeglichen \(item["last_seen"] as? String ?? "–")\(origin)")
    }
}

if let first = arguments.first, ["run", "toolbox", "commands", "log"].contains(first) {
    arguments.removeFirst()
    switch first {
    case "run": runCommand()
    case "toolbox": toolboxCommand()
    case "commands": commandsCommand()
    default: logCommand()
    }
    exit(0)
}

if arguments.first == "sync" {
    arguments.removeFirst()
    let command = arguments.isEmpty ? "status" : arguments.removeFirst()
    let name = value("--name")
    switch command {
    case "status":
        let answer = call(["op": "remote_admin", "action": "sync_status"])
        guard answer["status"] as? String == "ok" else { fail(message(for: answer["status"] as? String ?? "?", detail: nil)) }
        syncSummary(answer["sync"] as? [String: Any])
    case "create", "join":
        guard let folder = arguments.first else { fail("sync \(command) <ordner>", code: 64) }
        let path = (folder as NSString).expandingTildeInPath
        var params: [String: Any] = ["folder": URL(fileURLWithPath: path).standardizedFileURL.path]
        if let name { params["name"] = name }
        let answer = admin("sync_\(command)", params, timeout: 120)
        if command == "join" {
            print("Beitritt angefragt. Prüfcode dieses Geräts: \(answer["fingerprint"] as? String ?? "?")")
            print("Auf einem Gerät des Verbunds zulassen (Mac-App „Synchronisation“ oder finksafe-cli sync approve <id>),")
            print("nachdem du dort denselben Prüfcode siehst.")
        } else {
            print("✓ Verbund angelegt")
        }
        syncSummary(answer["sync"] as? [String: Any])
    case "approve", "remove":
        guard let id = arguments.first else { fail("sync \(command) <id> – die id zeigt finksafe-cli sync status", code: 64) }
        let answer = admin("sync_\(command)", ["member": id], timeout: 120)
        print(command == "approve" ? "✓ Gerät zugelassen" : "✓ Gerät entfernt – neuer Tresorschlüssel; Zugangsdaten, die das Gerät kannte, beim Dienst ändern")
        syncSummary(answer["sync"] as? [String: Any])
    case "now", "leave":
        let answer = admin("sync_\(command)", [:], timeout: 120)
        print(command == "now" ? "✓ abgeglichen" : "✓ Verbund verlassen (Dateien im Ordner bleiben)")
        syncSummary(answer["sync"] as? [String: Any])
    default:
        fail("unbekannter Befehl „sync \(command)“ – finksafe-cli --help", code: 64)
    }
    exit(0)
}

#if !os(Linux)
if arguments.first == "notaus" {
    arguments.removeFirst()
    guard arguments.isEmpty || arguments == ["status"] else {
        fail("Auf dem Mac lösen die App (Not-Aus) und die iPhone-App den Not-Aus aus; aufheben mit Touch ID in der App. finksafe-cli zeigt nur den Zustand.", code: 64)
    }
    let answer = call(["op": "remote_admin", "action": "notaus_status"])
    guard answer["status"] as? String == "ok" else { fail(message(for: answer["status"] as? String ?? "?", detail: nil)) }
    printEmergency(answer["notaus"] as? [String: Any])
    exit(0)
}
#endif

#if os(Linux)
if let first = arguments.first, managementCommands.contains(first) {
    runManagement()
    exit(0)
}
#endif

guard arguments.first == "remote" else { fail("unbekannter Befehl – finksafe-cli --help", code: 64) }
arguments.removeFirst()
let command = arguments.isEmpty ? "status" : arguments.removeFirst()

switch command {
case "status":
    let answer = call(["op": "remote_admin", "action": "status"])
    guard answer["status"] as? String == "ok" else { fail(message(for: answer["status"] as? String ?? "?", detail: nil)) }
    guard answer["configured"] as? Bool == true else {
        print("Fernfreigabe: nicht eingerichtet – finksafe-cli remote setup")
        exit(0)
    }
    print("Fernfreigabe: eingerichtet")
    print("  Freigabeseite: \(answer["origin"] as? String ?? "?")")
    let passkeys = answer["passkeys"] as? [[String: Any]] ?? []
    print("  Passkeys: \(passkeys.isEmpty ? "keine – finksafe-cli remote enroll" : "")")
    for key in passkeys { print("    \(key["name"] as? String ?? "?")  (seit \(key["created"] as? String ?? "?"), id \(key["id"] as? String ?? "?"))") }
    let devices = answer["devices"] as? [[String: Any]] ?? []
    print("  iPhone-App: \(devices.isEmpty ? "nicht gekoppelt – finksafe-cli remote pair" : "")\(answer["apns"] as? Bool == true ? "" : " (Apple-Push nicht eingerichtet – finksafe-cli remote apns)")")
    for device in devices {
        print("    \(device["name"] as? String ?? "?")  (Push \(device["push"] as? Bool == true ? "an" : "aus"), zuletzt \(device["last_seen"] as? String ?? "–"), id \(device["id"] as? String ?? "?"))")
    }
    print("  Offene Anfragen: \(answer["pending_requests"] as? Int ?? 0)")
    if answer["admin_blocked"] as? Bool == true { print("  Terminal-Verwaltung gesperrt (3 falsche Passwörter) – App neu starten") }

case "setup":
    var params: [String: Any] = [:]
    let host = value("--host") ?? tailscaleHost()
    guard let host else { fail("Tailscale-Adresse nicht gefunden – --host <mac>.ts.net angeben", code: 64) }
    params["host"] = host
    let port = value("--port").map { Int($0) ?? -1 } ?? 47124
    params["port"] = port
    if let server = value("--ntfy-server") { params["ntfy_server"] = server }
    if let topic = value("--ntfy-topic") { params["ntfy_topic"] = topic }
    let wantsToken = flag("--ntfy-token")
    if flag("--clear-ntfy-token") { params["ntfy_token"] = NSNull() }
    let skipServe = flag("--no-serve")
    guard arguments.isEmpty else { fail("unbekannte Option: \(arguments[0])", code: 64) }

    #if os(Linux)
    if wantsToken { params["ntfy_token"] = secret("ntfy-Zugangstoken: ") }
    let answer = admin("setup", params)
    #else
    var request = params
    request["op"] = "remote_admin"
    request["action"] = "setup"
    request["password"] = loginPassword()
    if wantsToken { request["ntfy_token"] = secret("ntfy-Zugangstoken: ") }
    let answer = call(request)
    guard answer["status"] as? String == "ok" else {
        switch answer["status"] as? String {
        case "denied":
            let left = answer["attempts_left"] as? Int ?? 0
            fail(wrongPassword(left))
        case "blocked": fail("Nach 3 falschen Passwörtern gesperrt – App neu starten.")
        default: fail(message(for: answer["status"] as? String ?? "?", detail: answer["detail"] as? String))
        }
    }
    #endif
    print("✓ Fernfreigabe gesichert")
    print("  Freigabeseite: \(answer["origin"] as? String ?? "?")")
    print("  ntfy: \(answer["ntfy_server"] as? String ?? "?")  Thema: \(answer["ntfy_topic"] as? String ?? "?")")
    print("        → in der ntfy-App auf dem iPhone dieses Thema abonnieren")
    if (answer["passkeys"] as? Int ?? 0) == 0 { print("  Noch kein Passkey – als Nächstes: finksafe-cli remote enroll") }

    if !skipServe {
        // Tailnet HTTPS port → the broker's local approval port (different: tailscale serve listens on *:<port>).
        let local = "http://127.0.0.1:\(answer["approval_port"] as? Int ?? 47125)"
        let wanted = "https://\(host):\(port)"
        if let current = tailscale(["serve", "status"]), current.output.contains(wanted), current.output.contains(local) {
            print("✓ Tailscale-Weiterleitung \(wanted) → \(local) besteht")
        } else if let result = tailscale(["serve", "--bg", "--https=\(port)", local]) {
            print(result.status == 0 ? "✓ Tailscale-Weiterleitung eingerichtet: \(wanted) → \(local)" : "✗ tailscale serve fehlgeschlagen:\n\(result.output)")
        } else {
            print("✗ tailscale nicht gefunden – selbst ausführen: tailscale serve --bg --https=\(port) \(local)")
        }
    }

case "enroll":
    let answer = admin("enroll")
    guard let url = answer["enroll_url"] as? String else { fail("keine Einrichtungsadresse erhalten") }
    let minutes = (answer["expires_in"] as? Int ?? 600) / 60
    print("Auf dem iPhone öffnen (mit Tailscale verbunden), dann „Passkey anlegen“ mit Face ID:\n")
    print("  \(url)\n")
    printQR(url)
    print("\nGilt \(minutes) Minuten und einmal. Danach: finksafe-cli remote status")

case "test-push":
    _ = admin("test_push", timeout: 30)
    print("✓ Testnachricht gesendet – sie sollte jetzt auf dem iPhone ankommen.")

case "delete-passkey":
    guard let id = arguments.first else { fail("delete-passkey <id> – die id zeigt finksafe-cli remote status", code: 64) }
    _ = admin("delete_passkey", ["id": id])
    print("✓ Passkey gelöscht")

case "pair":
    let answer = admin("pair")
    guard let url = answer["pair_url"] as? String else { fail("keine Kopplungsadresse erhalten") }
    let minutes = (answer["expires_in"] as? Int ?? 600) / 60
    print("In der Finksafe-App auf dem iPhone „Mit Mac koppeln“ und diesen Code scannen (iPhone mit Tailscale verbunden):\n")
    printQR(url)
    print("\nGilt \(minutes) Minuten und einmal. Danach: finksafe-cli remote status")

case "apns":
    guard let team = value("--team-id"), let key = value("--key-id"), let file = value("--key-file") else {
        fail("apns --team-id T --key-id K --key-file AuthKey_K.p8 – Schlüssel aus developer.apple.com › Keys (Apple Push Notifications service)", code: 64)
    }
    let topic = value("--topic")
    guard arguments.isEmpty else { fail("unbekannte Option: \(arguments[0])", code: 64) }
    guard let pem = try? String(contentsOfFile: (file as NSString).expandingTildeInPath, encoding: .utf8) else { fail("\(file) nicht lesbar", code: 66) }
    var params: [String: Any] = ["team_id": team, "key_id": key, "private_key": pem]
    if let topic { params["topic"] = topic }
    _ = admin("apns", params)
    print("✓ Apple-Push eingerichtet (Schlüssel \(key.uppercased())). Die .p8-Datei kannst du jetzt sicher verwahren oder löschen.")

case "delete-device":
    guard let id = arguments.first else { fail("delete-device <id> – die id zeigt finksafe-cli remote status", code: 64) }
    _ = admin("delete_device", ["id": id])
    print("✓ iPhone entkoppelt")

case "disable":
    _ = admin("disable")
    print("✓ Fernfreigabe ausgeschaltet (Einstellungen, Passkeys und gekoppelte iPhones gelöscht)")

default:
    fail("unbekannter Befehl „\(command)“ – finksafe-cli --help", code: 64)
}
