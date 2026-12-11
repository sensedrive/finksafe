// Commands through Finksafe (docs/adr/0006). Agent side (`run`, `toolbox`) talks to the request channel exactly like the
// MCP server, on macOS and Linux; the human side (`commands`, `log`) goes through the gated admin path: remote_admin with
// the login password on macOS, the admin socket on Linux. No secret ever passes through here.
#if canImport(Glibc)
import Glibc
#endif
import Foundation

private func text(_ value: Any?) -> String { value as? String ?? "?" }

/// Agent part of --help (macOS and Linux).
let commandsUsage = """
Für Agenten – Befehle über Finksafe (Anfrageport wie der MCP-Server; ist FINKSAFE_AGENT_KEY gesetzt, gibt die CLI den
Eintrag damit frei, bevor ein gemerkter Befehl läuft):
  finksafe-cli toolbox [--doctor]           Werkzeugkasten: Werkzeuge, passende Einträge, Beispiele; --doctor: was fehlt
  finksafe-cli run [--entry E] [--tool T] [--env NAME=vorlage]… [--stdin vorlage] [--file NAME=vorlage]… [--cwd DIR]
                   [--timeout S] [--wait S] [--reason TEXT] [--input-file PFAD|-] -- programm argumente…
  finksafe-cli run --request <id> [--wait S]  auf eine Bestätigung weiter warten, dann ausführen
      {{feld}} = Feld des Eintrags, {{files.NAME}} = Pfad der kurzlebigen Datei NAME. Geheime Felder nur in --env,
      --stdin, --file – nie im Befehl. Ohne --entry: der eine Eintrag, der zum Werkzeug passt. Jeden neuen Befehl
      bestätigt der Mensch; wartet er noch: Exit 75, Anfrage-id auf stdout. Sonst Exit-Code und bereinigte Ausgabe des
      Befehls (124 = Zeitlimit, 127 = Werkzeug fehlt, 77 = abgelehnt/nicht freigegeben/Not-Aus, 64 = ungültig).
"""

private func number(_ value: Any?) -> Int? { (value as? NSNumber)?.intValue }

// MARK: request channel

func brokerAddress() -> (String, UInt16) {
    let text = ProcessInfo.processInfo.environment["FINKSAFE_BROKER"] ?? "127.0.0.1:47123"
    guard let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]) else {
        fail("FINKSAFE_BROKER muss host:port sein", code: 64)
    }
    return (String(text[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]")), port)
}

private let environment = ProcessInfo.processInfo.environment
let agentKey = (environment["FINKSAFE_AGENT_KEY"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

/// Audit identity of an agent using finksafe-cli: the fields the MCP server sends. pid is the agent's shell.
let agentIdentity: [String: Any] = {
    let name = (environment["FINKSAFE_AGENT_NAME"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    return [
        "client": "finksafe-cli", "name": name.isEmpty ? NSNull() : String(name.prefix(60)),
        "pid": Int(getppid()), "key": agentKey.isEmpty ? NSNull() : agentKey,
    ]
}()

/// One JSON line to the broker's request port, one back.
func brokerRequest(_ message: [String: Any], agent: [String: Any], timeout: Int) -> [String: Any] {
    var object = message
    object["agent"] = agent
    guard var data = try? JSONSerialization.data(withJSONObject: object) else { fail("interner Fehler") }
    data.append(0x0A)

    let (host, port) = brokerAddress()
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    #if os(Linux)
    hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
    let sendFlags = Int32(MSG_NOSIGNAL)
    #else
    hints.ai_socktype = SOCK_STREAM
    let sendFlags: Int32 = 0
    #endif
    var info: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, String(port), &hints, &info) == 0, let first = info else { fail("Broker-Adresse \(host) unbekannt") }
    defer { freeaddrinfo(info) }
    let fd = socket(first.pointee.ai_family, first.pointee.ai_socktype, first.pointee.ai_protocol)
    guard fd >= 0 else { fail("Socket fehlgeschlagen") }
    defer { close(fd) }
    #if !os(Linux)
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    #endif
    var wait = timeval(tv_sec: timeout, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
    guard connect(fd, first.pointee.ai_addr, first.pointee.ai_addrlen) == 0 else {
        #if os(Linux)
        fail("Finksafe läuft nicht (kein Broker auf \(host):\(port)) – systemctl status finksafe", code: 69)
        #else
        fail("Finksafe läuft nicht (kein Broker auf \(host):\(port)). App starten: open -a Finksafe", code: 69)
        #endif
    }
    let sent = data.withUnsafeBytes { buffer -> Bool in
        var offset = 0
        while offset < buffer.count {
            let count = send(fd, buffer.baseAddress! + offset, buffer.count - offset, sendFlags)
            guard count > 0 else { return false }
            offset += count
        }
        return true
    }
    guard sent else { fail("Senden fehlgeschlagen", code: 69) }

    var reply = Data()
    var buffer = [UInt8](repeating: 0, count: 65536)
    while !reply.contains(0x0A) {
        let count = recv(fd, &buffer, buffer.count, 0)
        guard count > 0 else { break }
        reply.append(contentsOf: buffer[0..<count])
    }
    guard let line = reply.split(separator: 0x0A).first,
          let answer = (try? JSONSerialization.jsonObject(with: Data(line))) as? [String: Any] else { fail("keine Antwort vom Broker", code: 69) }
    return answer
}

private func agentCall(_ message: [String: Any], timeout: Int = 60) -> [String: Any] {
    brokerRequest(message, agent: agentIdentity, timeout: timeout)
}

/// For printing commands: shell-quoted where needed.
func shellLine(_ argv: [String]) -> String {
    let plain = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_./:=@%+,{}"))
    return argv.map { item in
        if !item.isEmpty, item.unicodeScalars.allSatisfy({ plain.contains($0) }) { return item }
        return "'" + item.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }.joined(separator: " ")
}

/// Note for the agent on stderr; stdout stays the command's.
private func note(_ message: String) {
    FileHandle.standardError.write(Data("finksafe: \(message)\n".utf8))
}

// MARK: toolbox

private func toolboxTools() -> [[String: Any]] {
    let reply = agentCall(["op": "toolbox"], timeout: 30)
    guard reply["status"] as? String == "ok", let tools = reply["tools"] as? [[String: Any]] else {
        fail("Werkzeugkasten nicht verfügbar (\(text(reply["status"]))) – ist Finksafe aktuell?", code: 69)
    }
    return tools
}

/// Install hint for this platform first, then whatever else the profile names.
private func installHint(_ tool: [String: Any]) -> String {
    let install = tool["install"] as? [String: String] ?? [:]
    func command(_ manager: String, _ package: String) -> String {
        switch manager {
        case "brew": "brew install \(package)"
        case "apt": "sudo apt install \(package)"
        default: "\(manager): \(package)"
        }
    }
    #if os(Linux)
    let preferred = "apt"
    #else
    let preferred = "brew"
    #endif
    if let package = install[preferred] { return command(preferred, package) }
    let others = install.sorted { $0.key < $1.key }.map { command($0.key, $0.value) }
    return others.isEmpty ? "kein Installationshinweis" : others.joined(separator: " · ")
}

func toolboxCommand() {
    let doctor = flag("--doctor")
    guard arguments.isEmpty else { fail("unbekannte Option: \(arguments[0]) – toolbox [--doctor]", code: 64) }
    let tools = toolboxTools()
    guard !tools.isEmpty else { return print("Der Werkzeugkasten ist leer.") }
    let installed = tools.filter { $0["installed"] as? Bool == true }

    if doctor {
        print("Werkzeugkasten: \(installed.count) von \(tools.count) Werkzeugen installiert (geprüft im PATH von Finksafe)")
        for tool in tools {
            let entries = (tool["entries"] as? [String] ?? []).count
            let fits = entries == 0 ? "" : "  (passt zu \(entries) \(entries == 1 ? "Eintrag" : "Einträgen"))"
            if tool["installed"] as? Bool == true {
                print("✓ \(text(tool["id"]))  \(tool["path"] as? String ?? "")\(fits)")
            } else {
                print("✗ \(text(tool["id"]))  fehlt – \(installHint(tool))\(fits)")
            }
        }
        #if os(Linux)
        print("Finksafe führt Befehle als Dienstbenutzer finksafe aus: Werkzeuge systemweit installieren (z. B. /usr/bin, /usr/local/bin).")
        #endif
        return
    }

    for tool in tools {
        let present = tool["installed"] as? Bool == true
        print("\(present ? "✓" : "✗") \(text(tool["id"]))  \(text(tool["name"]))\(present ? "" : "  – nicht installiert: \(installHint(tool))")")
        print("    Programme: \((tool["binaries"] as? [String] ?? []).joined(separator: ", "))")
        let entries = tool["entries"] as? [String] ?? []
        print("    Einträge: \(entries.isEmpty ? "keine passenden" : entries.joined(separator: ", "))")
        for example in tool["examples"] as? [[String]] ?? [] {
            let entry = entries.count == 1 ? "" : " --entry <eintrag>"
            print("    Beispiel: finksafe-cli run\(entry) -- \(shellLine(example))")
        }
        if let help = tool["help"] as? String, !help.isEmpty { print("    Anmeldung: \(help)") }
        if let persists = tool["persists"] as? String, !persists.isEmpty { print("    Achtung: speichert die Anmeldung in \(persists)") }
    }
}

// MARK: run

private func assignment(_ item: String, _ option: String) -> (String, String) {
    guard let equals = item.firstIndex(of: "="), equals != item.startIndex else { fail("\(option) NAME=vorlage", code: 64) }
    return (String(item[..<equals]), String(item[item.index(after: equals)...]))
}

func runCommand() {
    var entry: String?, tool: String?, stdin: String?, cwd: String?, reason: String?, requestID: String?, inputFile: String?
    var env: [String: String] = [:], files: [String: String] = [:]
    var timeout: Int?, wait: Int?
    while !arguments.isEmpty {
        let option = arguments.removeFirst()
        func next() -> String {
            guard !arguments.isEmpty else { fail("\(option) braucht einen Wert", code: 64) }
            return arguments.removeFirst()
        }
        switch option {
        case "--entry": entry = next()
        case "--tool": tool = next()
        case "--env": let (key, template) = assignment(next(), option); env[key] = template
        case "--file": let (key, template) = assignment(next(), option); files[key] = template
        case "--stdin": stdin = next()
        case "--cwd": cwd = next()
        case "--timeout":
            guard let seconds = Int(next()), (1...600).contains(seconds) else { fail("--timeout 1 bis 600 Sekunden", code: 64) }
            timeout = seconds
        case "--wait":
            guard let seconds = Int(next()), (0...120).contains(seconds) else { fail("--wait 0 bis 120 Sekunden", code: 64) }
            wait = seconds
        case "--reason": reason = next()
        case "--request": requestID = next()
        case "--input-file": inputFile = next()
        default: fail("unbekannte Option „\(option)“ – den Befehl hinter -- schreiben: finksafe-cli run [optionen] -- programm argumente…", code: 64)
        }
    }
    let argv = commandArgv ?? []
    guard !argv.isEmpty || requestID != nil else {
        fail("run [--entry E] [optionen] -- programm argumente…  (Werkzeuge und Beispiele: finksafe-cli toolbox)", code: 64)
    }

    // Without --entry: the one entry that fits the tool.
    if entry == nil, requestID == nil {
        let name = URL(fileURLWithPath: argv[0]).lastPathComponent
        let tools = toolboxTools()
        let match = tools.first { candidate in
            if let tool { return candidate["id"] as? String == tool }
            return (candidate["binaries"] as? [String] ?? []).contains(name)
        }
        guard let match else { fail("„\(tool ?? name)“ ist nicht im Werkzeugkasten – --entry angeben (finksafe-cli toolbox)", code: 64) }
        let fitting = match["entries"] as? [String] ?? []
        guard fitting.count == 1 else {
            fail(fitting.isEmpty ? "Kein Eintrag passt zu \(text(match["name"])) – --entry angeben"
                                 : "Mehrere Einträge passen zu \(text(match["name"])): \(fitting.joined(separator: ", ")) – --entry wählen", code: 64)
        }
        entry = fitting[0]
    }

    var input: String?
    if let inputFile {
        let data: Data
        if inputFile == "-" {
            data = FileHandle.standardInput.readDataToEndOfFile()
        } else {
            guard let read = FileManager.default.contents(atPath: (inputFile as NSString).expandingTildeInPath) else { fail("\(inputFile) nicht lesbar", code: 66) }
            data = read
        }
        guard data.count <= 1 << 20 else { fail("--input-file höchstens 1 MiB", code: 64) }
        guard let string = String(data: data, encoding: .utf8) else { fail("--input-file muss UTF-8-Text sein", code: 64) }
        input = string
    }
    if let path = cwd, !path.hasPrefix("/") {
        let expanded = (path as NSString).expandingTildeInPath
        cwd = expanded.hasPrefix("/") ? expanded
            : URL(fileURLWithPath: expanded, relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)).standardizedFileURL.path
    }

    // Remembered commands run only while the entry is granted: with an agent key, grant it first.
    if !agentKey.isEmpty, let entry {
        let list = agentCall(["op": "list_entries"])
        let known = (list["entries"] as? [[String: Any]] ?? []).first { $0["id"] as? String == entry || $0["name"] as? String == entry }
        if let known, known["granted"] as? Bool != true {
            let unlocked = agentCall(["op": "unlock", "agent_key": agentKey])
            if unlocked["status"] as? String != "unlocked" { note("Agentenschlüssel: \(text(unlocked["status"])) – weiter ohne Freigabe") }
        }
    }

    var request: [String: Any] = ["op": "exec"]
    if !argv.isEmpty { request["argv"] = argv }
    if let entry { request["entry"] = entry }
    if let tool { request["tool"] = tool }
    if !env.isEmpty { request["env"] = env }
    if let stdin { request["stdin"] = stdin }
    if !files.isEmpty { request["files"] = files }
    if let cwd { request["cwd"] = cwd }
    if let input { request["input"] = input }
    if let timeout { request["timeout_seconds"] = timeout }
    if let reason { request["reason"] = reason }
    if let wait { request["wait_seconds"] = wait }
    if let requestID { request["request_id"] = requestID }
    // Broker defaults: waits 60 s for the human, runs up to 120 s.
    let reply = agentCall(request, timeout: (wait ?? 60) + (timeout ?? 120) + 25)

    let status = text(reply["status"])
    if let hint = reply["hint"] as? String, status != "approval_required" { note(hint) }
    switch status {
    case "ok":
        FileHandle.standardOutput.write(Data((reply["stdout"] as? String ?? "").utf8))
        FileHandle.standardError.write(Data((reply["stderr"] as? String ?? "").utf8))
        if let redacted = number(reply["redacted"]), redacted > 0 { note("\(redacted) \(redacted == 1 ? "Stelle" : "Stellen") geschwärzt") }
        if reply["truncated"] as? Bool == true { note("Ausgabe gekürzt (mehr als 1 MiB)") }
        if reply["timed_out"] as? Bool == true {
            note("Zeitlimit überschritten (\(timeout ?? 120) s) – abgebrochen")
            exit(124)
        }
        exit(Int32(truncatingIfNeeded: number(reply["exit_code"]) ?? 1))
    case "approval_required":
        let id = text(reply["request_id"])
        print(id)
        note("Der Befehl wartet auf Bestätigung in Finksafe (Mac, iPhone oder Freigabeseite) – noch \(number(reply["expires_in"]) ?? 0) s.")
        for risk in reply["risks"] as? [[String: Any]] ?? [] { note("Risiko: \(text(risk["text"]))") }
        note("Sag dem Menschen Bescheid und warte dann weiter: finksafe-cli run --request \(id) --wait 120")
        exit(75)
    case "denied": fail("Der Mensch hat den Befehl abgelehnt.", code: 77)
    case "emergency_stop": fail(message(for: status, detail: nil), code: 77)
    case "locked", "not_granted":
        fail("Eintrag nicht freigegeben – \(agentKey.isEmpty ? "FINKSAFE_AGENT_KEY setzen oder den Menschen freigeben lassen" : "der Agentenschlüssel gilt nicht für ihn")", code: 77)
    case "expired":
        fail(reply["hint"] == nil ? "Die Bestätigung ist verfallen – Befehl erneut anfragen." : "Die Freigabe des Eintrags ist abgelaufen.", code: reply["hint"] == nil ? 1 : 77)
    case "tool_missing": fail("„\(argv.first ?? "?")“ ist auf dem Rechner von Finksafe nicht installiert – finksafe-cli toolbox --doctor", code: 127)
    case "spawn_failed": fail("Der Befehl ließ sich nicht starten.", code: 126)
    case "secret_in_arguments":
        fail("Ein geheimes Feld steht im Befehl oder in --cwd – Geheimnisse nur über --env, --stdin oder --file (z. B. --env PGPASSWORD={{password}}).", code: 64)
    case "unknown_field": fail("Eine Vorlage nennt ein Feld, das der Eintrag nicht hat ({{feld}} = Feldschlüssel des Plugins).", code: 64)
    case "invalid_request": fail("Ungültige Anfrage (Eintrag oder Anfrage unbekannt, Vorlage fehlerhaft oder Grenzen überschritten).", code: 64)
    case "cwd_missing": fail("Das Arbeitsverzeichnis gibt es für Finksafe nicht (--cwd).", code: 66)
    case "too_many_requests": fail("Schon drei offene Anfragen – erst entscheiden lassen.", code: 75)
    case "already_used": fail("Diese Bestätigung wurde schon benutzt – Befehl erneut anfragen.", code: 1)
    default: fail("Finksafe kann den Befehl nicht ausführen (\(status)).", code: 69)
    }
}

// MARK: human side

func commandsCommand() {
    if arguments.first == "forget" {
        arguments.removeFirst()
        guard arguments.count == 2 else { fail("commands forget <eintrag> <id> – die id zeigt finksafe-cli commands <eintrag>", code: 64) }
        let params: [String: Any] = ["entry": arguments[0], "command": arguments[1]]
        #if os(Linux)
        op("command_forget", params)
        #else
        _ = admin("command_forget", params)
        #endif
        print("✓ Befehl vergessen – beim nächsten Mal fragt Finksafe wieder")
        return
    }
    guard arguments.count == 1, !arguments[0].hasPrefix("-") else { fail("commands <eintrag> | commands forget <eintrag> <id>", code: 64) }
    let reference = arguments[0]
    #if os(Linux)
    let entries = op("status")["entries"] as? [[String: Any]] ?? []
    guard let found = entries.first(where: { $0["id"] as? String == reference }) ?? entries.first(where: { $0["name"] as? String == reference }) else {
        fail("Unbekannter Eintrag „\(reference)“ – finksafe-cli entry list")
    }
    let name = text(found["name"]), id = text(found["id"])
    let commands = found["commands"] as? [[String: Any]] ?? []
    #else
    let answer = admin("command_list", ["entry": reference])
    let name = answer["entry_name"] as? String ?? reference, id = answer["entry"] as? String ?? reference
    let commands = answer["commands"] as? [[String: Any]] ?? []
    #endif
    guard !commands.isEmpty else { return print("Keine gemerkten Befehle für „\(name)“.") }
    print("Gemerkte Befehle für „\(name)“ (laufen ohne Rückfrage, solange der Eintrag freigegeben ist):")
    for command in commands {
        print("  \(text(command["id"]))")
        print("    \(shellLine(command["argv_display"] as? [String] ?? []))")
        var details: [String] = []
        if let tool = command["tool"] as? String { details.append("Werkzeug \(tool)") }
        if let cwd = command["cwd"] as? String { details.append("in \(cwd)") }
        details.append("seit \(text(command["created"]))")
        details.append("zuletzt \(command["last_used"] as? String ?? "–")")
        details.append("\(number(command["uses"]) ?? 0)× benutzt")
        print("    \(details.joined(separator: ", "))")
    }
    print("Vergessen: finksafe-cli commands forget \(id) <id>")
}

/// `log` (Linux also `audit`): the audit log, with --commands only exec and remembered/forgotten commands.
func logCommand() {
    let commandsOnly = flag("--commands")
    let limit = value("--limit").map { Int($0) ?? -1 } ?? 50
    guard (1...1000).contains(limit) else { fail("--limit 1 bis 1000", code: 64) }
    guard arguments.isEmpty else { fail("unbekannte Option: \(arguments[0]) – log [--commands] [--limit N]", code: 64) }
    var params: [String: Any] = ["limit": limit]
    if commandsOnly { params["actions"] = ["exec", "command_remember", "command_forget"] }
    #if os(Linux)
    let answer = op("audit_log", params)
    #else
    let answer = admin("audit", params)
    #endif
    let integrity = text(answer["integrity"])
    print("Audit-Log: \(number(answer["total"]) ?? 0) Einträge, Prüfkette \(integrity == "ok" ? "intakt" : integrity)")
    for record in answer["records"] as? [[String: Any]] ?? [] {
        let actor = record["actor"] as? [String: Any] ?? [:]
        let entry = (record["entry"] as? [String: Any]).map { "  „\(text($0["name"]))“" } ?? ""
        let detail = (record["detail"] as? String).map { "  \($0)" } ?? ""
        print("\(text(record["time"]))  \(text(actor["name"]))  \(text(record["action"]))\(entry)\(detail)  → \(text(record["result"]))")
    }
}
