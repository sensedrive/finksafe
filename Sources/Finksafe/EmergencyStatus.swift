import Foundation

/// `notaus` object of the status (ADR 0009): the Not-Aus of the whole Verbund and, within a Verbund, every instance with
/// its acknowledgement. Foundation only, so the parsing and texts also compile outside the app.
struct EmergencyStatus: Hashable {
    let active: Bool
    let time: Date?
    let deviceName: String
    /// `app`, `iphone`, `cli`
    let via: String
    /// Mac and Linux members of the Verbund (no iPhones, none removed); empty without a Verbund.
    let instances: [EmergencyInstanceStatus]

    init?(_ dict: [String: Any]) {
        guard let active = dict["active"] as? Bool else { return nil }
        self.active = active
        time = (dict["time"] as? String).flatMap(parseDate)
        deviceName = (dict["device_name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "unbekanntes Gerät"
        via = dict["via"] as? String ?? ""
        instances = (dict["instances"] as? [[String: Any]] ?? []).compactMap(EmergencyInstanceStatus.init)
    }

    /// „Not-Aus aktiv seit 14:32, ausgelöst laut Martins iPhone“
    var title: String {
        "Not-Aus aktiv seit \(time.map { formatTimeOfDay($0) } ?? "–"), ausgelöst laut \(deviceName)"
    }

    /// „Not-Aus – ausgelöst laut Martins iPhone über iPhone“ (sidebar footer).
    var footer: String {
        let way = emergencyViaLabel(via)
        return "Not-Aus – ausgelöst laut \(deviceName)" + (way.isEmpty ? "" : " über \(way)")
    }
}

/// `notaus.instances[]` of the status.
struct EmergencyInstanceStatus: Identifiable, Hashable {
    let id: String
    let name: String
    /// `macos` or `linux`
    let platform: String
    let isSelf: Bool
    /// It took over the current state.
    let confirmed: Bool
    /// When it took over the current state; nil = not reached yet or no time known.
    let confirmedAt: Date?
    /// When its device document was last written; nil = never.
    let lastSeen: Date?

    init?(_ dict: [String: Any]) {
        guard let id = dict["id"] as? String else { return nil }
        self.id = id
        name = (dict["name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? id
        platform = dict["platform"] as? String ?? ""
        isSelf = dict["self"] as? Bool ?? false
        confirmed = dict["confirmed"] as? Bool ?? false
        confirmedAt = confirmed ? (dict["confirmed_at"] as? String).flatMap(parseDate) : nil
        lastSeen = (dict["last_seen"] as? String).flatMap(parseDate)
    }

    /// „macOS · bestätigt 14:32“ or „Linux · noch nicht erreicht · zuletzt abgeglichen 13:58“
    var stateText: String {
        let platformName = platform == "macos" ? "macOS" : (platform == "linux" ? "Linux" : platform)
        var parts = platformName.isEmpty ? [] : [platformName]
        if confirmed {
            parts.append(confirmedAt.map { "bestätigt \(formatTimeOfDay($0))" } ?? "bestätigt")
        } else {
            parts.append("noch nicht erreicht")
            if let lastSeen { parts.append("zuletzt abgeglichen \(formatTimeOfDay(lastSeen))") }
        }
        return parts.joined(separator: " · ")
    }
}

/// German name of the way a Not-Aus was triggered (`via`).
func emergencyViaLabel(_ via: String) -> String {
    switch via {
    case "app": return "App"
    case "iphone": return "iPhone"
    case "cli": return "Terminal"
    default: return ""
    }
}

/// Shown instead of a silent refusal when someone tries to grant or approve while the Not-Aus is active.
let emergencyGrantHint = "Not-Aus aktiv – zuerst den Not-Aus aufheben, dann freigeben."

/// Local time of day as `HH:mm`, or `dd.MM. HH:mm` if not today.
func formatTimeOfDay(_ date: Date, now: Date = Date()) -> String {
    (Calendar.current.isDate(date, inSameDayAs: now) ? timeOfDayFormatter : dayAndTimeFormatter).string(from: date)
}

private let timeOfDayFormatter = germanDateFormatter("HH:mm")
private let dayAndTimeFormatter = germanDateFormatter("dd.MM. HH:mm")

private func germanDateFormatter(_ format: String) -> DateFormatter {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "de_DE")
    formatter.dateFormat = format
    return formatter
}
