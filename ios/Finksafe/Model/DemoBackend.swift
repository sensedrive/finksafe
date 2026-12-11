#if DEBUG
import Foundation

/// Sample Mac for screenshots and UI work: launch with `-demo YES` (optionally `-demoScreen request|grant|settings`).
actor DemoBackend: Backend {
    static let pairing = Pairing(origin: URL(string: "https://macbook-pro-von-martin.tail2ee974.ts.net:47124")!,
                                 deviceID: "demo", name: "iPhone 17 Pro", mac: "macbook-pro-von-martin.tail2ee974.ts.net",
                                 apnsToken: "demo")

    private var base: DeviceStatus
    private var deadlines: [String: Date] = [:]

    init() {
        let start = Date()
        base = try! JSONDecoder().decode(DeviceStatus.self, from: Data(Self.sample.utf8))
        for request in base.pending { deadlines[request.id] = start.addingTimeInterval(request.expiresIn) }
        for grant in base.grants { deadlines[grant.id] = start.addingTimeInterval(grant.remaining) }
    }

    func status() async throws -> DeviceStatus {
        try await Task.sleep(for: .milliseconds(150))
        let now = Date()
        var status = base
        status.pending = base.pending.compactMap { request in
            guard let left = deadlines[request.id]?.timeIntervalSince(now), left > 0 else { return nil }
            var request = request
            request.expiresIn = left.rounded(.up)
            return request
        }
        status.grants = base.grants.compactMap { grant in
            guard let left = deadlines[grant.id]?.timeIntervalSince(now), left > 0 else { return nil }
            var grant = grant
            grant.remaining = left.rounded(.up)
            return grant
        }
        status.entries = base.entries.map { entry in
            var entry = entry
            let covering = status.grants.filter { $0.entries == nil || $0.entries!.contains(entry.name) }
            entry.remaining = covering.map(\.remaining).max()
            entry.granted = entry.remaining != nil
            return entry
        }
        return status
    }

    func approve(request: String, reason: String) async throws -> Int {
        try await Task.sleep(for: .milliseconds(500))
        guard let index = base.pending.firstIndex(where: { $0.id == request }) else { throw APIError.server("not_pending") }
        let request = base.pending.remove(at: index)
        addGrant(entries: request.entries.map(\.name), minutes: request.minutes, source: "iPhone „iPhone 17 Pro“")
        log("approve_request", detail: "\(request.agent.name): \(request.entries.map(\.name).joined(separator: ", ")) · \(request.minutes) min", result: "approved")
        return request.minutes
    }

    func deny(request: String) async throws {
        guard let index = base.pending.firstIndex(where: { $0.id == request }) else { throw APIError.server("not_pending") }
        let request = base.pending.remove(at: index)
        log("deny_request", detail: "\(request.agent.name): \(request.entries.map(\.name).joined(separator: ", "))", result: "denied")
    }

    func lock() async throws {
        base.grants = []
        log("lock", detail: "alle Freigaben beendet", result: "locked")
    }

    func grant(entries: [String], minutes: Int, reason: String) async throws {
        try await Task.sleep(for: .milliseconds(500))
        let names = base.entries.filter { entries.contains($0.id) }.map(\.name)
        addGrant(entries: names, minutes: minutes, source: "iPhone „iPhone 17 Pro“")
        log("grant", detail: "\(names.joined(separator: ", ")) · \(minutes) min", result: "ok")
    }

    func updateToken(_ token: String?) async throws {}

    func unpair() async throws {}

    private func addGrant(entries: [String], minutes: Int, source: String) {
        let id = UUID().uuidString
        deadlines[id] = Date().addingTimeInterval(Double(minutes * 60))
        base.grants.insert(DeviceStatus.Grant(id: id, source: source, entries: entries, remaining: Double(minutes * 60)), at: 0)
    }

    private func log(_ action: String, detail: String, result: String) {
        base.activity.insert(DeviceStatus.Activity(at: Date(), actor: "iPhone „iPhone 17 Pro“", action: action, entry: nil,
                                                   detail: detail, result: result), at: 0)
    }

    private static let sample = """
    {"status":"ok","mac":"macbook-pro-von-martin.tail2ee974.ts.net","device":{"id":"demo","name":"iPhone 17 Pro"},
     "pending":[{"id":"r1","agent":{"name":"Claude Code","verified":true,"client":"claude-code"},
                 "entries":[{"id":"e2","name":"Hetzner Cloud","plugin":"Hetzner"},{"id":"e3","name":"DigitalOcean Prod","plugin":"DigitalOcean"}],
                 "minutes":30,"reason":"Alte Snapshots prüfen und ungenutzte Volumes aufräumen","expires_in":274}],
     "grants":[{"id":"g1","source":"Touch ID am Mac","entries":["GitHub finksmart"],"remaining":1312}],
     "entries":[{"id":"e1","name":"GitHub finksmart","plugin":"github","plugin_name":"GitHub","granted":true,"remaining":1312},
                {"id":"e2","name":"Hetzner Cloud","plugin":"hetzner","plugin_name":"Hetzner","granted":false,"remaining":null},
                {"id":"e3","name":"DigitalOcean Prod","plugin":"digitalocean","plugin_name":"DigitalOcean","granted":false,"remaining":null},
                {"id":"e4","name":"Cloudflare DNS","plugin":"cloudflare","plugin_name":"Cloudflare","granted":false,"remaining":null},
                {"id":"e5","name":"Stripe Live","plugin":"stripe","plugin_name":"Stripe","granted":false,"remaining":null}],
     "activity":[{"at":"2026-12-11T09:41:12Z","actor":"Claude Code","action":"request_access","entry":null,"detail":"Hetzner Cloud, DigitalOcean Prod · 30 min","result":"pending"},
                 {"at":"2026-12-11T09:32:40Z","actor":"Claude Code","action":"request","entry":"GitHub finksmart","detail":"GET /repos/finksmart/finksafe/pulls","result":"HTTP 200"},
                 {"at":"2026-12-11T09:30:05Z","actor":"Finksafe-App","action":"grant","entry":null,"detail":"GitHub finksmart · 30 min","result":"ok"},
                 {"at":"2026-12-11T08:58:51Z","actor":"Codex","action":"deny_request","entry":null,"detail":"Codex: Stripe Live · 60 min","result":"denied"}]}
    """
}
#endif
