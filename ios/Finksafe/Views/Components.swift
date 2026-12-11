import SwiftUI

/// Remaining time as m:ss, ticking every second.
struct Countdown: View {
    let deadline: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            Text(Self.format(deadline.timeIntervalSince(context.date)))
                .monospacedDigit()
        }
    }

    static func format(_ seconds: Double) -> String {
        let total = max(0, Int(seconds.rounded(.up)))
        if total >= 3600 { return String(format: "%d:%02d:%02d", total / 3600, total / 60 % 60, total % 60) }
        return String(format: "%d:%02d", total / 60, total % 60)
    }
}

/// Countdown in a tinted capsule.
struct CountdownBadge: View {
    let deadline: Date
    var tint: Color = .orange
    var symbol = "timer"

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
            Countdown(deadline: deadline)
        }
        .font(.footnote.weight(.semibold))
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(tint.opacity(0.14), in: Capsule())
    }
}

/// Rounded square with a key; green when the entry is open.
struct EntryIcon: View {
    var granted = false

    var body: some View {
        Image(systemName: granted ? "lock.open.fill" : "key.fill")
            .font(.system(size: 15, weight: .semibold))
            .foregroundStyle(granted ? Color.white : Color.accentColor)
            .frame(width: 32, height: 32)
            .background(granted ? Color.accentColor : Color.accentColor.opacity(0.14),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}

struct VerifiedBadge: View {
    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: "checkmark.seal.fill")
            Text("bestätigt")
        }
        .font(.caption.weight(.semibold))
        .foregroundStyle(.green)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Agent bestätigt")
    }
}

struct ActivityRow: View {
    let record: DeviceStatus.Activity

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: Self.symbol(record.action))
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(Self.color(record.result) ?? .secondary)
                .frame(width: 22, height: 22)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline) {
                    Text(Self.label(record.action))
                        .font(.subheadline.weight(.medium))
                    Spacer(minLength: 8)
                    if let at = record.at {
                        Text(at.formatted(.relative(presentation: .named).locale(Locale(identifier: "de_DE"))))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if let line = subtitle {
                    Text(line)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
        }
        .padding(.vertical, 2)
    }

    private var subtitle: String? {
        let parts = [record.actor, record.entry, record.detail].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    static func label(_ action: String) -> String {
        switch action {
        case "list_entries": "Einträge gelistet"
        case "check_login": "Login geprüft"
        case "request": "Anfrage"
        case "unlock": "Freigabe per Schlüssel"
        case "lock": "Gesperrt"
        case "grant": "Freigegeben"
        case "request_access": "Freigabe angefragt"
        case "approve_request": "Anfrage freigegeben"
        case "deny_request": "Anfrage abgelehnt"
        case "request_expired": "Anfrage abgelaufen"
        case "remote_save": "Fernfreigabe eingerichtet"
        case "remote_disable": "Fernfreigabe ausgeschaltet"
        case "remote_apns_save": "Push eingerichtet"
        case "remote_test_push": "Testnachricht gesendet"
        case "remote_enroll", "remote_credential_add": "Passkey hinzugefügt"
        case "remote_credential_delete": "Passkey gelöscht"
        case "remote_pair": "iPhone gekoppelt"
        case "remote_device_delete": "iPhone entkoppelt"
        case "save_entry": "Eintrag gespeichert"
        case "delete_entry": "Eintrag gelöscht"
        case "check_entry": "Verbindung getestet"
        case "totp_code": "OTP-Code angezeigt"
        case "copy_secret": "Geheimnis kopiert"
        case "reload_vault": "Tresor freigegeben"
        case "exec": "Befehl ausgeführt"
        case "command_remember": "Befehl gemerkt"
        case "command_forget": "Befehl vergessen"
        case "notaus": "Not-Aus"
        case "notaus_lift": "Not-Aus aufgehoben"
        default: action
        }
    }

    static func symbol(_ action: String) -> String {
        switch action {
        case "lock": "lock.fill"
        case "grant", "unlock", "approve_request": "lock.open.fill"
        case "request_access": "hand.raised.fill"
        case "deny_request": "xmark.circle.fill"
        case "request_expired": "clock.badge.xmark"
        case "remote_pair", "remote_device_delete": "iphone"
        case "request": "arrow.up.right"
        case "exec": "terminal.fill"
        case "command_remember", "command_forget": "terminal"
        case "notaus": "exclamationmark.octagon.fill"
        case "notaus_lift": "checkmark.shield.fill"
        default: "circle.fill"
        }
    }

    /// Green for success, red for refusals and client errors, orange for locked/expired.
    static func color(_ result: String?) -> Color? {
        guard let result = result?.lowercased() else { return nil }
        if result.hasPrefix("http "), let code = Int(result.dropFirst(5).prefix(3)) {
            return (200..<300).contains(code) ? .green : (400..<500).contains(code) ? .red : nil
        }
        switch result {
        case "ok", "success", "unlocked", "approved", "lifted": return .green
        case "denied", "triggered", "emergency_stop": return .red
        case "locked", "expired", "pending": return .orange
        default: return result.hasPrefix("invalid") ? .red : nil
        }
    }
}

/// Short message at the bottom of the screen after an action.
struct Toast: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "checkmark.circle.fill")
            .font(.subheadline.weight(.semibold))
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
            .background(.regularMaterial, in: Capsule())
            .shadow(color: .black.opacity(0.12), radius: 12, y: 4)
    }
}

extension Binding where Value == Bool {
    /// True while `item` is set; setting false clears it.
    init<Item>(present item: Binding<Item?>) {
        self.init(get: { item.wrappedValue != nil }, set: { if !$0 { item.wrappedValue = nil } })
    }
}
