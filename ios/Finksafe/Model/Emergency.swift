import Foundation

/// `notaus` of the status and of the `notaus`/`notaus_lift` replies (ADR 0009): the Not-Aus of the whole Verbund and,
/// within a Verbund, every Mac and Linux instance with its acknowledgement. Foundation only.
struct EmergencyState: Equatable, Sendable {
    struct Instance: Equatable, Identifiable, Sendable {
        var id: String
        var name: String
        /// `macos` or `linux`
        var platform: String
        /// The instance that answered (the paired Mac, or the one called directly).
        var isSelf: Bool
        /// It took over the current state.
        var confirmed: Bool
        var confirmedAt: Date?
        /// When its device document was last written; nil = never.
        var lastSeen: Date?
        /// Address of its approval page (`device.origin`); nil = only the sync reaches it.
        var origin: URL?
    }

    var active: Bool
    var time: Date?
    var deviceName: String
    /// `app`, `iphone`, `cli`
    var via: String
    var instances: [Instance]

    /// „seit 14:32 · ausgelöst laut Martins iPhone“
    var subtitle: String {
        "seit \(time.map { EmergencyText.timeOfDay($0) } ?? "–") · ausgelöst laut \(deviceName)"
    }
}

extension EmergencyState.Instance {
    /// „macOS“, „Linux“ – with „zuletzt abgeglichen 13:58“ while not reached.
    var detail: String {
        let platformName = platform == "macos" ? "macOS" : (platform == "linux" ? "Linux" : platform)
        var parts = platformName.isEmpty ? [] : [platformName]
        if !confirmed, let lastSeen { parts.append("zuletzt abgeglichen \(EmergencyText.timeOfDay(lastSeen))") }
        return parts.joined(separator: " · ")
    }

    /// „bestätigt 14:32“ or „noch nicht erreicht“.
    var stateText: String {
        guard confirmed else { return "noch nicht erreicht" }
        return confirmedAt.map { "bestätigt \(EmergencyText.timeOfDay($0))" } ?? "bestätigt"
    }
}

extension EmergencyState: Decodable {
    private enum CodingKeys: String, CodingKey { case active, time, via, instances
        case deviceName = "device_name"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        active = (try? c.decodeIfPresent(Bool.self, forKey: .active)) ?? false
        time = (try? c.decodeIfPresent(String.self, forKey: .time)).flatMap(EmergencyText.date)
        deviceName = (try? c.decodeIfPresent(String.self, forKey: .deviceName)).flatMap { $0.isEmpty ? nil : $0 }
            ?? "unbekanntes Gerät"
        via = (try? c.decodeIfPresent(String.self, forKey: .via)) ?? ""
        instances = (try? c.decodeIfPresent([Instance].self, forKey: .instances)) ?? []
    }
}

extension EmergencyState.Instance: Decodable {
    private enum CodingKeys: String, CodingKey { case id, name, platform, confirmed, origin
        case isSelf = "self", confirmedAt = "confirmed_at", lastSeen = "last_seen"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = (try? c.decodeIfPresent(String.self, forKey: .name)).flatMap { $0.isEmpty ? nil : $0 } ?? id
        platform = (try? c.decodeIfPresent(String.self, forKey: .platform)) ?? ""
        isSelf = (try? c.decodeIfPresent(Bool.self, forKey: .isSelf)) ?? false
        confirmed = (try? c.decodeIfPresent(Bool.self, forKey: .confirmed)) ?? false
        confirmedAt = confirmed ? (try? c.decodeIfPresent(String.self, forKey: .confirmedAt)).flatMap(EmergencyText.date) : nil
        lastSeen = (try? c.decodeIfPresent(String.self, forKey: .lastSeen)).flatMap(EmergencyText.date)
        origin = (try? c.decodeIfPresent(String.self, forKey: .origin)).flatMap(Self.httpsURL)
    }

    /// Only https addresses are called directly.
    private static func httpsURL(_ text: String) -> URL? {
        guard let url = URL(string: text), url.scheme == "https", url.host?.isEmpty == false else { return nil }
        return url
    }
}

/// Another instance of the Verbund the iPhone can call directly when the paired Mac does not answer.
/// Remembered at every status call (spec #11, „iPhone“).
struct KnownInstance: Codable, Equatable, Sendable {
    var id: String
    var name: String
    var origin: URL

    private static let key = "notausInstances"

    /// The other instances with an address, from a status of the paired Mac at `macOrigin`.
    static func others(in state: EmergencyState, macOrigin: URL) -> [KnownInstance] {
        state.instances.compactMap { instance in
            guard !instance.isSelf, let origin = instance.origin, origin.host != macOrigin.host else { return nil }
            return KnownInstance(id: instance.id, name: instance.name, origin: origin)
        }
    }

    static func load(from defaults: UserDefaults = .standard) -> [KnownInstance] {
        guard let data = defaults.data(forKey: key) else { return [] }
        return (try? JSONDecoder().decode([KnownInstance].self, from: data)) ?? []
    }

    static func save(_ instances: [KnownInstance], to defaults: UserDefaults = .standard) {
        if instances.isEmpty {
            defaults.removeObject(forKey: key)
        } else if let data = try? JSONEncoder().encode(instances) {
            defaults.set(data, forKey: key)
        }
    }
}

/// Outcome of calling the other instances directly while the paired Mac did not answer.
struct DirectEmergencyReport: Equatable, Sendable {
    var confirmed: [String]
    var unreachable: [String]
    /// The first instance that confirmed, with its state; shown and lifted there while the Mac does not answer.
    var answer: (state: EmergencyState, origin: URL)? { first.map { ($0.state, $0.origin) } }

    private var first: Answer?

    private struct Answer: Equatable, Sendable {
        var state: EmergencyState
        var origin: URL
    }

    /// `replies[i]` is the reply of `targets[i]`; nil = not reachable or no valid reply.
    init(targets: [KnownInstance], replies: [EmergencyState?]) {
        confirmed = []
        unreachable = []
        for (target, state) in zip(targets, replies) {
            if let state, state.active {
                confirmed.append(target.name)
                if first == nil { first = Answer(state: state, origin: target.origin) }
            } else {
                unreachable.append(target.name)
            }
        }
    }

    var title: String { confirmed.isEmpty ? "Not-Aus nicht ausgelöst" : "Not-Aus direkt ausgelöst" }

    var text: String {
        var lines = ["Der Mac antwortet nicht. Der Not-Aus ging direkt an die anderen Instanzen."]
        if !confirmed.isEmpty { lines.append("Bestätigt: \(confirmed.joined(separator: ", "))") }
        if !unreachable.isEmpty { lines.append("Nicht erreichbar: \(unreachable.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }
}

enum EmergencyText {
    /// Footer under the button.
    static let hint = "Sperrt sofort jede Finksafe-Instanz. Aufheben nur mit Face ID, Touch ID oder als Admin auf Linux."
    static let confirmTitle = "Not-Aus auslösen?"
    static let confirmMessage = "Jede Finksafe-Instanz sperrt sofort: Freigaben enden, laufende Anfragen und Befehle brechen ab, "
        + "offene Anfragen werden abgelehnt. Aufheben geht nur mit Face ID, Touch ID oder als Admin auf Linux."
    /// Footer under the card.
    static let activeFooter = "Alle Freigaben sind beendet, offene Anfragen abgelehnt. Aufheben gilt für alle Instanzen und "
        + "öffnet nichts: Agenten brauchen danach eine neue Freigabe."
    /// Face ID reason when lifting.
    static let liftReason = "Not-Aus auf allen Instanzen aufheben"
    static let noOthers = "Der Mac antwortet nicht, und dieses iPhone kennt keine andere Instanz mit Adresse. "
        + "Der Not-Aus ist nicht ausgelöst."

    /// Under „Mac nicht erreichbar“: where the Not-Aus goes instead.
    static func unreachableHint(_ others: [KnownInstance]) -> String {
        others.isEmpty
            ? "Antwortet der Mac nicht, kennt dieses iPhone keine andere Instanz, die es direkt erreichen kann."
            : "Antwortet der Mac nicht, geht der Not-Aus direkt an die anderen Instanzen: \(others.map(\.name).joined(separator: ", "))."
    }

    /// `HH:mm`, or `dd.MM. HH:mm` if not today.
    static func timeOfDay(_ date: Date, now: Date = Date()) -> String {
        (Calendar.current.isDate(date, inSameDayAs: now) ? timeFormatter : dayFormatter).string(from: date)
    }

    static func date(_ text: String) -> Date? {
        (try? Date(text, strategy: .iso8601))
            ?? (try? Date(text, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
    }

    private static let timeFormatter = formatter("HH:mm")
    private static let dayFormatter = formatter("dd.MM. HH:mm")

    private static func formatter(_ format: String) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "de_DE")
        formatter.dateFormat = format
        return formatter
    }
}
