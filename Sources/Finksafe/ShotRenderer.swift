#if DEBUG
import AppKit
import SwiftUI

/// Debug builds only: `FINKSAFE_RENDER_SHOTS=<dir> .build/debug/Finksafe` renders views with sample data to PNGs in
/// <dir> and exits. Starts no broker and reads no vault.
@MainActor
enum ShotRenderer {
    static func run(into dir: URL) {
        NSApplication.shared.setActivationPolicy(.prohibited)
        NSApp.appearance = NSAppearance(named: .aqua)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        guard let status = VaultStatus(reply: sampleReply) else { return }
        let model = AppModel(preview: status)
        let tools = sampleTools.compactMap(ToolInfo.init)
        for request in status.pendingRequests where request.command != nil {
            render(CommandApprovalView(request: request) { _ in }, model, nil, dir.appending(path: "command-sheet-\(request.id).png"))
        }
        render(PendingRequestBanner().frame(width: 900), model, nil, dir.appending(path: "request-banner.png"))
        var stoppedReply = sampleReply
        stoppedReply["notaus"] = sampleEmergency
        if let stopped = VaultStatus(reply: stoppedReply) {
            render(EmergencyBanner().frame(width: 900), AppModel(preview: stopped), nil, dir.appending(path: "notaus-banner.png"))
        }
        for selected in ["doctl", "psql"] {
            let feed = ToolboxFeed(preview: tools, selection: selected)
            let view = HStack(spacing: 0) {
                ToolboxListView(feed: feed).frame(width: 320)
                Divider()
                if let tool = feed.selectedTool { ToolDetailView(tool: tool).frame(width: 600) }
            }
            render(view, model, CGSize(width: 921, height: 640), dir.appending(path: "toolbox-\(selected).png"))
        }
        if let entry = status.entry("db-shop") {
            render(EntryDetailView(entry: entry) {}, model, CGSize(width: 680, height: 600), dir.appending(path: "entry-detail.png"))
        }
        if let entry = status.entry("ssh-web") {
            render(EntryEditorView(request: .edit(entry)) { _ in }, model, nil, dir.appending(path: "editor-ssh.png"))
        }
    }

    private static func render(_ view: some View, _ model: AppModel, _ size: CGSize?, _ url: URL) {
        let host = NSHostingView(rootView: view.environmentObject(model).background(Color(nsColor: .windowBackgroundColor)))
        let frame = NSRect(origin: .zero, size: size ?? host.fittingSize)
        let window = NSWindow(contentRect: frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = host
        host.frame = frame
        RunLoop.current.run(until: Date().addingTimeInterval(0.6))
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
        host.cacheDisplay(in: host.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
    }

    private static let field = { (key: String, label: String, type: String, extra: [String: Any]) -> [String: Any] in
        ["key": key, "label": label, "type": type].merging(extra) { $1 }
    }

    private static var sampleReply: [String: Any] {
        let now = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-7200))
        return [
            "ok": true,
            "plugins": [
                ["id": "postgres", "name": "PostgreSQL", "base": NSNull(), "has_check": false, "fields": [
                    field("host", "Host", "text", ["required": true]), field("port", "Port", "text", ["default": "5432"]),
                    field("user", "Benutzer", "text", ["required": true]), field("password", "Passwort", "secret", ["required": true]),
                    field("database", "Datenbank", "text", [:]),
                ]],
                ["id": "ssh", "name": "SSH", "base": NSNull(), "has_check": false, "fields": [
                    field("host", "Host", "text", ["required": true]), field("port", "Port", "text", ["default": "22"]),
                    field("user", "Benutzer", "text", ["required": true]),
                    field("private_key", "Privater Schlüssel", "secret", ["multiline": true, "help": "OpenSSH-Schlüssel, z. B. ~/.ssh/id_ed25519"]),
                    field("passphrase", "Passphrase", "secret", [:]),
                ]],
                ["id": "digitalocean", "name": "DigitalOcean", "base": "https://api.digitalocean.com", "has_check": true, "fields": [
                    field("token", "API-Token", "secret", ["required": true]),
                ]],
            ],
            "entries": [
                ["id": "db-shop", "name": "Shop-Datenbank", "plugin": "postgres", "granted": true,
                 "values": ["host": "db.shop.internal", "port": "5432", "user": "shop", "database": "shop"],
                 "secrets": ["password": true],
                 "commands": [
                    ["id": "a1", "argv_display": ["pg_dump", "--format=custom", "--file", "/tmp/shop.dump"], "tool": "psql",
                     "created": now, "last_used": now, "uses": 4],
                    ["id": "b2", "argv_display": ["psql", "-c", "select count(*) from orders"], "tool": "psql",
                     "cwd": "/Users/martin/shop", "created": now, "uses": 0],
                 ]],
                ["id": "ssh-web", "name": "Webserver", "plugin": "ssh", "values": ["host": "web1.example.org", "user": "deploy"],
                 "secrets": ["private_key": true, "passphrase": false]],
                ["id": "do", "name": "DigitalOcean Team", "plugin": "digitalocean", "secrets": ["token": true]],
            ],
            "grants": [["id": "g1", "source": "touchid", "entries": ["db-shop"], "remaining": 2400]],
            "pending_requests": [
                ["id": "psql", "kind": "command", "agent": ["name": "Claude Code", "verified": true],
                 "entries": ["db-shop"], "entry_names": ["Shop-Datenbank"], "minutes": 0, "expires_in": 287,
                 "reason": "Bestellungen von gestern zählen",
                 "command": ["entry": "db-shop", "entry_name": "Shop-Datenbank", "tool": "psql",
                             "argv_display": ["psql", "-c", "select count(*) from orders where created > now() - interval '1 day'"],
                             "env_keys": ["PGPASSWORD", "PGHOST", "PGPORT", "PGUSER", "PGDATABASE"], "stdin": false, "files": [],
                             "cwd": NSNull(), "risks": [], "persists": NSNull()]],
                ["id": "risky", "kind": "command", "agent": ["name": "codex", "verified": false],
                 "entries": ["ssh-web"], "entry_names": ["Webserver"], "minutes": 0, "expires_in": 95, "reason": "",
                 "command": ["entry": "ssh-web", "entry_name": "Webserver", "tool": NSNull(),
                             "argv_display": ["bash", "-c", "cat ‹Datei key› | base64"],
                             "env_keys": [], "stdin": false, "files": ["key"], "cwd": "/Users/martin/projekte/web",
                             "risks": [
                                ["code": "shell", "text": "Führt beliebigen Code aus – kann das Geheimnis ausgeben"],
                                ["code": "custom_injection", "text": "Der Agent bestimmt selbst, wohin das Geheimnis geht"],
                                ["code": "unknown_tool", "text": "Unbekanntes Werkzeug – prüfe, was es mit dem Geheimnis macht"],
                             ], "persists": NSNull()]],
                ["id": "docker", "kind": "command", "agent": ["name": "Claude Code", "verified": true],
                 "entries": ["ssh-web"], "entry_names": ["Webserver"], "minutes": 0, "expires_in": 540, "reason": "Image pushen",
                 "command": ["entry": "ssh-web", "entry_name": "Webserver", "tool": "docker",
                             "argv_display": ["docker", "login", "registry.example.org", "--username", "deploy", "--password-stdin"],
                             "env_keys": [], "stdin": true, "files": [], "cwd": NSNull(),
                             "risks": [["code": "persists", "text": "Speichert die Anmeldung in ~/.docker/config.json – dort kann ein Agent sie lesen"]],
                             "persists": "~/.docker/config.json"]],
                ["id": "access", "agent": ["name": "Claude Code", "verified": true], "entries": ["do"],
                 "entry_names": ["DigitalOcean Team"], "minutes": 30, "expires_in": 412, "reason": "Droplets auflisten"],
            ],
        ]
    }

    private static var sampleEmergency: [String: Any] {
        let iso = ISO8601DateFormatter()
        let triggered = iso.string(from: Date().addingTimeInterval(-300))
        return [
            "active": true, "time": triggered, "device_id": "phone", "device_name": "Martins iPhone", "via": "iphone", "version": 4,
            "instances": [
                ["id": "mac", "name": "Martins MacBook Pro", "platform": "macos", "self": true, "confirmed": true,
                 "confirmed_at": triggered, "last_seen": triggered, "origin": NSNull()],
                ["id": "build", "name": "build-01", "platform": "linux", "self": false, "confirmed": true,
                 "confirmed_at": triggered, "last_seen": triggered, "origin": "https://build-01.tailnet.ts.net"],
                ["id": "nas", "name": "nas", "platform": "linux", "self": false, "confirmed": false, "confirmed_at": NSNull(),
                 "last_seen": iso.string(from: Date().addingTimeInterval(-2400)), "origin": NSNull()],
            ],
        ]
    }

    private static let sampleTools: [[String: Any]] = [
        ["id": "psql", "name": "PostgreSQL (psql, pg_dump …)", "binaries": ["psql", "pg_dump", "pg_restore", "pg_dumpall"],
         "installed": true, "path": "/opt/homebrew/bin/psql", "entries": ["db-shop"],
         "examples": [["psql", "-c", "select version()"], ["pg_dump", "--format=custom", "--file", "backup.dump"]],
         "help": "Verbindung kommt aus den Feldern des Eintrags (PGHOST/PGUSER …); Passwort über PGPASSWORD.",
         "persists": NSNull(), "install": ["brew": "libpq", "apt": "postgresql-client"]],
        ["id": "doctl", "name": "DigitalOcean (doctl)", "binaries": ["doctl"], "installed": false, "entries": ["do"],
         "examples": [["doctl", "compute", "droplet", "list"]],
         "help": "Token über DIGITALOCEAN_ACCESS_TOKEN.", "install": ["brew": "doctl", "apt": "doctl"]],
        ["id": "docker", "name": "Docker Registry (docker login)", "binaries": ["docker"], "installed": true,
         "path": "/usr/local/bin/docker", "entries": [], "examples": [["docker", "login", "{{registry}}", "--username", "{{username}}", "--password-stdin"]],
         "help": "Passwort über die Standardeingabe (--password-stdin).", "persists": "~/.docker/config.json",
         "install": ["brew": "docker"]],
        ["id": "ssh", "name": "SSH (ssh, scp, rsync)", "binaries": ["ssh", "scp", "rsync"], "installed": true,
         "path": "/usr/bin/ssh", "entries": ["ssh-web"], "examples": [["ssh", "-i", "{{files.key}}", "-o", "IdentitiesOnly=yes", "deploy@web1"]],
         "install": [:]],
        ["id": "hcloud", "name": "Hetzner Cloud (hcloud)", "binaries": ["hcloud"], "installed": false, "entries": [],
         "examples": [], "install": ["brew": "hcloud"]],
    ]
}
#endif
