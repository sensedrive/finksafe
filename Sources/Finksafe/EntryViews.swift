import SwiftUI

struct EntryListView: View {
    @EnvironmentObject private var model: AppModel
    let entries: [Entry]
    @Binding var selection: String?
    @Binding var search: String

    var body: some View {
        List(selection: $selection) {
            ForEach(entries) { entry in
                EntryRow(entry: entry, plugin: model.status.plugin(entry.plugin)).tag(entry.id)
            }
        }
        .searchable(text: $search, placement: .sidebar, prompt: "Einträge durchsuchen")
        .overlay {
            if entries.isEmpty {
                if search.isEmpty {
                    ContentUnavailableView("Keine Einträge", systemImage: "tray",
                                           description: Text("Lege mit „+“ den ersten Eintrag an."))
                } else {
                    ContentUnavailableView.search(text: search)
                }
            }
        }
    }
}

struct EntryRow: View {
    let entry: Entry
    let plugin: Plugin?

    var body: some View {
        HStack(spacing: 10) {
            Avatar(name: entry.name, size: 32)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name).fontWeight(.medium).lineLimit(1)
                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 4)
            if entry.granted {
                Image(systemName: "lock.open.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
                    .help("Freigegeben")
            }
        }
        .padding(.vertical, 3)
    }

    private var subtitle: String {
        let pluginName = plugin?.name ?? entry.plugin
        guard let identifier = entry.identifier(plugin: plugin) else { return pluginName }
        return "\(pluginName) · \(identifier)"
    }
}

struct EntryDetailView: View {
    @EnvironmentObject private var model: AppModel
    let entry: Entry
    let onEdit: () -> Void

    @State private var checking = false
    @State private var checkResult: String?
    @State private var confirmDelete = false

    private var plugin: Plugin? { model.status.plugin(entry.plugin) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                header
                fields
                actions
                if checking {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Verbindung wird getestet …").foregroundStyle(.secondary)
                    }
                } else if let checkResult {
                    CheckResultLabel(result: checkResult)
                }
                if !entry.commands.isEmpty {
                    RememberedCommandsView(entry: entry)
                }
                EntryRecentActivity(entryID: entry.id)
            }
            .padding(24)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .confirmationDialog("„\(entry.name)“ löschen?", isPresented: $confirmDelete) {
            Button("Löschen", role: .destructive) {
                Task { _ = await model.deleteEntry(entry) }
            }
        } message: {
            Text("Der Eintrag und alle seine Geheimnisse werden aus dem Tresor entfernt.")
        }
    }

    private var header: some View {
        HStack(spacing: 14) {
            Avatar(name: entry.name, size: 56)
            VStack(alignment: .leading, spacing: 4) {
                Text(entry.name).font(.title2.weight(.semibold)).textSelection(.enabled)
                HStack(spacing: 6) {
                    Image(systemName: plugin?.symbol ?? "key")
                    Text(plugin?.name ?? entry.plugin)
                }
                .foregroundStyle(.secondary)
                if entry.granted, let remaining = model.status.remaining(for: entry.id) {
                    Label("Freigegeben · \(formatClock(remaining))", systemImage: "lock.open.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                        .monospacedDigit()
                } else if model.status.emergencyActive {
                    Label("Gesperrt (Not-Aus)", systemImage: "exclamationmark.octagon.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        }
    }

    private var fields: some View {
        let rows = plugin?.fields ?? entry.values.keys.sorted().compactMap {
            PluginField(["key": $0, "label": $0, "type": "text"])
        }
        return VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(rows.enumerated()), id: \.element.key) { index, field in
                if index > 0 { Divider() }
                FieldRow(entry: entry, field: field, plugin: plugin)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
            }
        }
        .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.2)))
    }

    private var actions: some View {
        HStack {
            Button("Bearbeiten", systemImage: "pencil", action: onEdit)
                .disabled(!model.status.vaultReadable)
            if plugin?.http != false {
                Button("Verbindung testen", systemImage: "checkmark.shield") {
                    Task {
                        checking = true
                        checkResult = await model.checkEntry(entry.id)
                        checking = false
                    }
                }
                .disabled(checking || plugin?.hasCheck == false)
                .help(plugin?.hasCheck == false ? "Dieses Plugin hat keine Login-Prüfung." : "Login einmal gegen die Seite prüfen")
            }
            Button("Für 1 Stunde freigeben", systemImage: "lock.open") {
                Task { await model.grant([entry.id], reason: grantReason([entry.name])) }
            }
            Spacer()
            Button("Löschen", systemImage: "trash", role: .destructive) { confirmDelete = true }
        }
        .disabled(!model.brokerRunning)
    }
}

/// „Gemerkte Befehle“: commands that run without asking while the entry is granted.
struct RememberedCommandsView: View {
    @EnvironmentObject private var model: AppModel
    let entry: Entry
    @State private var forgetting: Set<String> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Gemerkte Befehle").font(.headline)
            Text("Laufen ohne Rückfrage, solange der Eintrag freigegeben ist.")
                .font(.caption)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(entry.commands.enumerated()), id: \.element.id) { index, command in
                    if index > 0 { Divider() }
                    row(command)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                }
            }
            .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.2)))
        }
    }

    private func row(_ command: RememberedCommand) -> some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(command.commandLine)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Text(usage(command))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            Button("Vergessen", role: .destructive) {
                Task {
                    forgetting.insert(command.id)
                    await model.forgetCommand(command, entry: entry)
                    forgetting.remove(command.id)
                }
            }
            .controlSize(.small)
            .disabled(forgetting.contains(command.id) || !model.brokerRunning)
            .help("Mit Touch ID vergessen – beim nächsten Mal wird wieder gefragt")
        }
    }

    private func usage(_ command: RememberedCommand) -> String {
        var parts: [String] = []
        if let tool = command.tool { parts.append(tool) }
        if let cwd = command.cwd { parts.append("in \(cwd)") }
        parts.append(command.uses == 0 ? "noch nicht ausgeführt" : "\(command.uses)× ausgeführt")
        if let lastUsed = command.lastUsed {
            parts.append("zuletzt \(formatRelative(lastUsed))")
        } else {
            parts.append("gemerkt am \(formatDate(command.created))")
        }
        return parts.joined(separator: " · ")
    }
}

struct CheckResultLabel: View {
    let result: String

    var body: some View {
        switch result {
        case "success":
            Label("Login funktioniert", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case "invalid_credentials":
            Label("Zugangsdaten falsch", systemImage: "xmark.octagon.fill").foregroundStyle(.red)
        default:
            Label("\(brokerMessage(result)) (\(result))", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        }
    }
}

struct FieldRow: View {
    let entry: Entry
    let field: PluginField
    let plugin: Plugin?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(field.label).font(.caption).foregroundStyle(.secondary)
            switch field.kind {
            case .text, .url:
                if let value = entry.values[field.key], !value.isEmpty {
                    HStack(spacing: 8) {
                        Text(value).textSelection(.enabled)
                        CopyButton(help: "\(field.label) kopieren") { Clipboard.copy(value) }
                    }
                } else {
                    Text("–").foregroundStyle(.tertiary)
                }
            case .secret:
                SecretRow(entry: entry, field: field)
            case .totp:
                if entry.secrets[field.key] == true {
                    TOTPRow(entry: entry, field: field)
                } else {
                    Text("nicht gesetzt").foregroundStyle(.secondary)
                }
            case .passkey:
                PasskeyRow(entry: entry, field: field, canRegister: plugin?.passkeyRegistration == true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SecretState: View {
    let isSet: Bool

    var body: some View {
        HStack(spacing: 8) {
            Text("••••••••").font(.body.monospaced())
            Text(isSet ? "gesetzt" : "nicht gesetzt")
                .font(.caption)
                .padding(.horizontal, 6)
                .padding(.vertical, 1)
                .foregroundStyle(isSet ? Color.green : Color.secondary)
                .background(Capsule().fill((isSet ? Color.green : Color.secondary).opacity(0.15)))
        }
    }
}

/// A set secret can be copied after Touch ID; the value is never shown.
struct SecretRow: View {
    @EnvironmentObject private var model: AppModel
    let entry: Entry
    let field: PluginField
    @State private var copying = false

    var body: some View {
        let isSet = entry.secrets[field.key] == true
        HStack(spacing: 10) {
            SecretState(isSet: isSet)
            if isSet {
                Button {
                    Task {
                        copying = true
                        await model.copySecret(entry: entry, field: field)
                        copying = false
                    }
                } label: {
                    Label("Kopieren", systemImage: "doc.on.doc")
                }
                .disabled(copying || !model.brokerRunning)
                .help("Mit Touch ID in die Zwischenablage kopieren (wird nach \(Int(Clipboard.secretLifetime)) s geleert)")
            }
        }
    }
}

/// Small borderless copy icon that confirms with a checkmark.
struct CopyButton: View {
    let help: String
    let action: () -> Void
    @State private var copied = false

    var body: some View {
        Button {
            action()
            copied = true
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                copied = false
            }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .help(help)
    }
}

/// Shows the current one-time code after Touch ID; refreshes it on rollover and hides it after 60 s.
struct TOTPRow: View {
    @EnvironmentObject private var model: AppModel
    let entry: Entry
    let field: PluginField

    @State private var code: String?
    @State private var remaining = 0
    @State private var period = 30
    @State private var revealedAt: Date?
    @State private var loading = false

    private static let visibleFor: TimeInterval = 60

    var body: some View {
        if let code {
            HStack(spacing: 14) {
                Text(grouped(code))
                    .font(.system(size: 30, weight: .medium, design: .monospaced))
                    .textSelection(.enabled)
                ZStack {
                    Circle().stroke(Color.secondary.opacity(0.2), lineWidth: 3)
                    Circle()
                        .trim(from: 0, to: CGFloat(remaining) / CGFloat(max(period, 1)))
                        .stroke(remaining <= 5 ? Color.orange : Color.accentColor,
                                style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                        .animation(.linear(duration: 1), value: remaining)
                    Text("\(remaining)").font(.caption2).monospacedDigit()
                }
                .frame(width: 30, height: 30)
                Spacer()
                CopyButton(help: "Code kopieren") { Clipboard.copySecret(code) }
                Button("Ausblenden") { hide() }
                    .buttonStyle(.borderless)
            }
            .task(id: revealedAt) { await tick() }
        } else {
            HStack(spacing: 10) {
                SecretState(isSet: true)
                Button("Code anzeigen") { Task { await reveal() } }
                    .disabled(loading || !model.brokerRunning)
            }
        }
    }

    private func reveal() async {
        loading = true
        defer { loading = false }
        guard await model.authenticate("den Einmalcode für „\(entry.name)“ anzeigen"),
              let result = await model.totpCode(entryID: entry.id, field: field.key) else { return }
        apply(result)
        revealedAt = Date()
    }

    private func tick() async {
        while let revealedAt, code != nil {
            try? await Task.sleep(for: .seconds(1))
            if Task.isCancelled { return }
            if Date().timeIntervalSince(revealedAt) >= Self.visibleFor {
                hide()
                return
            }
            remaining -= 1
            if remaining <= 0 {
                // Same reveal window as the Touch ID check above, so no second prompt.
                guard let result = await model.totpCode(entryID: entry.id, field: field.key) else {
                    hide()
                    return
                }
                apply(result)
            }
        }
    }

    private func apply(_ result: (code: String, remaining: Int)) {
        code = result.code
        remaining = result.remaining
        period = max(period, result.remaining)
    }

    private func hide() {
        code = nil
        revealedAt = nil
        remaining = 0
    }

    private func grouped(_ code: String) -> String {
        guard code.count == 6 else { return code }
        return "\(code.prefix(3)) \(code.suffix(3))"
    }
}

struct PasskeyRow: View {
    @EnvironmentObject private var model: AppModel
    let entry: Entry
    let field: PluginField
    let canRegister: Bool

    @State private var working = false
    @State private var confirmDelete = false

    var body: some View {
        HStack(spacing: 10) {
            if case .some(.some(let passkey)) = entry.passkeys[field.key] {
                VStack(alignment: .leading, spacing: 2) {
                    Label(passkey.rpID ?? "Passkey", systemImage: "person.badge.key.fill")
                    Text("Erstellt \(formatDate(passkey.created))").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Passkey löschen", role: .destructive) { confirmDelete = true }
                    .disabled(working || !model.brokerRunning)
            } else {
                Text("Kein Passkey").foregroundStyle(.secondary)
                Spacer()
                Button("Passkey erstellen") {
                    Task {
                        working = true
                        await model.createPasskey(entryID: entry.id, field: field.key)
                        working = false
                    }
                }
                .disabled(working || !canRegister || !model.brokerRunning)
                .help(canRegister ? "Schlüsselpaar erzeugen und bei der Seite registrieren" : "Dieses Plugin kann keine Passkeys registrieren.")
            }
            if working { ProgressView().controlSize(.small) }
        }
        .confirmationDialog("Passkey von „\(entry.name)“ löschen?", isPresented: $confirmDelete) {
            Button("Passkey löschen", role: .destructive) {
                Task {
                    working = true
                    await model.deletePasskey(entryID: entry.id, field: field.key)
                    working = false
                }
            }
        } message: {
            Text("Der private Schlüssel wird aus dem Tresor entfernt. Bei der Seite bleibt er registriert, bis du ihn dort entfernst.")
        }
    }
}
