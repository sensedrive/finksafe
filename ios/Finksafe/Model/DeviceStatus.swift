import Foundation

/// Reply of the `status` call. `expiresIn` and `remaining` are seconds from the moment the reply arrived.
struct DeviceStatus: Equatable {
    struct Device: Equatable {
        var id: String
        var name: String
    }

    struct Agent: Equatable {
        var name: String
        var verified: Bool
        var client: String?
    }

    struct RequestEntry: Equatable, Identifiable {
        var id: String
        var name: String
        /// Plugin display name.
        var plugin: String
    }

    struct Request: Equatable, Identifiable {
        var id: String
        var agent: Agent
        var entries: [RequestEntry]
        var minutes: Int
        var reason: String
        var expiresIn: Double
    }

    struct Grant: Equatable, Identifiable {
        var id: String
        var source: String
        /// Entry names; nil = all entries.
        var entries: [String]?
        var remaining: Double
    }

    struct Entry: Equatable, Identifiable {
        var id: String
        var name: String
        var plugin: String
        var pluginName: String?
        var granted: Bool
        var remaining: Double?
    }

    struct Activity: Equatable {
        var at: Date?
        var actor: String?
        var action: String
        var entry: String?
        var detail: String?
        var result: String?
    }

    var mac: String
    var device: Device
    var pending: [Request]
    var grants: [Grant]
    var entries: [Entry]
    var activity: [Activity]
}

// Lenient decoding: the broker is a separate release; missing optional fields must not break the app.
// Kept in extensions so the memberwise initializers stay available (demo data).

extension DeviceStatus: Decodable {
    private enum CodingKeys: String, CodingKey { case mac, device, pending, grants, entries, activity }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mac = try c.decodeIfPresent(String.self, forKey: .mac) ?? ""
        device = try c.decode(Device.self, forKey: .device)
        pending = try c.decodeIfPresent([Request].self, forKey: .pending) ?? []
        grants = try c.decodeIfPresent([Grant].self, forKey: .grants) ?? []
        entries = try c.decodeIfPresent([Entry].self, forKey: .entries) ?? []
        activity = try c.decodeIfPresent([Activity].self, forKey: .activity) ?? []
    }
}

extension DeviceStatus.Device: Decodable {}

extension DeviceStatus.Agent: Decodable {
    private enum CodingKeys: String, CodingKey { case name, verified, client }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Agent"
        verified = (try? c.decodeIfPresent(Bool.self, forKey: .verified)) ?? false
        client = (try? c.decodeIfPresent(NameOrText.self, forKey: .client))?.value
    }
}

extension DeviceStatus.RequestEntry: Decodable {
    private enum CodingKeys: String, CodingKey { case id, name, plugin }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? id
        plugin = try c.decodeIfPresent(String.self, forKey: .plugin) ?? ""
    }
}

extension DeviceStatus.Request: Decodable {
    private enum CodingKeys: String, CodingKey { case id, agent, entries, minutes, reason
        case expiresIn = "expires_in"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        agent = try c.decodeIfPresent(DeviceStatus.Agent.self, forKey: .agent)
            ?? DeviceStatus.Agent(name: "Agent", verified: false, client: nil)
        entries = try c.decodeIfPresent([DeviceStatus.RequestEntry].self, forKey: .entries) ?? []
        minutes = Int((try c.decodeIfPresent(Double.self, forKey: .minutes) ?? 0).rounded())
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        expiresIn = try c.decodeIfPresent(Double.self, forKey: .expiresIn) ?? 0
    }
}

extension DeviceStatus.Grant: Decodable {
    private enum CodingKeys: String, CodingKey { case id, source, entries, remaining }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        source = try c.decodeIfPresent(String.self, forKey: .source) ?? ""
        entries = try c.decodeIfPresent([String].self, forKey: .entries)
        remaining = try c.decodeIfPresent(Double.self, forKey: .remaining) ?? 0
    }
}

extension DeviceStatus.Entry: Decodable {
    private enum CodingKeys: String, CodingKey { case id, name, plugin, granted, remaining
        case pluginName = "plugin_name"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? id
        plugin = try c.decodeIfPresent(String.self, forKey: .plugin) ?? ""
        pluginName = try c.decodeIfPresent(String.self, forKey: .pluginName)
        granted = try c.decodeIfPresent(Bool.self, forKey: .granted) ?? false
        remaining = try c.decodeIfPresent(Double.self, forKey: .remaining)
    }
}

extension DeviceStatus.Activity: Decodable {
    private enum CodingKeys: String, CodingKey { case at, actor, action, entry, detail, result }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        at = (try? c.decodeIfPresent(String.self, forKey: .at)).flatMap(Self.date)
        actor = (try? c.decodeIfPresent(NameOrText.self, forKey: .actor))?.value
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        entry = (try? c.decodeIfPresent(NameOrText.self, forKey: .entry))?.value
        detail = try? c.decodeIfPresent(String.self, forKey: .detail)
        result = try? c.decodeIfPresent(String.self, forKey: .result)
    }

    private static func date(_ text: String) -> Date? {
        (try? Date(text, strategy: .iso8601))
            ?? (try? Date(text, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
    }
}

/// A string, or the `name` of an object (audit actors and entries can be either).
private struct NameOrText: Decodable {
    let value: String?

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let text = try? container.decode(String.self) {
            value = text
            return
        }
        struct Named: Decodable { let name: String? }
        value = (try? container.decode(Named.self))?.name
    }
}
