import AppKit
import SwiftUI

/// Content column: existing agent keys with "Widerrufen".
struct AgentKeyListView: View {
    @EnvironmentObject private var model: AppModel
    @State private var revoking: AgentKey?

    var body: some View {
        List {
            ForEach(model.status.agentKeys) { key in
                HStack(spacing: 10) {
                    Image(systemName: "key.horizontal.fill")
                        .font(.title3)
                        .foregroundStyle(.tint)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(key.name).fontWeight(.medium)
                        Text(model.status.entryNames(key.entries))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        Text("Erstellt \(formatDate(key.created))")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    Spacer()
                    Button("Widerrufen", role: .destructive) { revoking = key }
                        .controlSize(.small)
                        .disabled(!model.brokerRunning)
                }
                .padding(.vertical, 3)
            }
        }
        .overlay {
            if model.status.agentKeys.isEmpty {
                ContentUnavailableView("Keine Agentenschlüssel", systemImage: "key.horizontal",
                                       description: Text("Rechts einen Schlüssel für einen Agenten erstellen."))
            }
        }
        .confirmationDialog("Schlüssel „\(revoking?.name ?? "")“ widerrufen?",
                            isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
                            presenting: revoking) { key in
            Button("Widerrufen", role: .destructive) {
                Task { await model.revokeAgentKey(key) }
            }
        } message: { _ in
            Text("Der Agent kann sich mit diesem Schlüssel nicht mehr selbst freischalten.")
        }
    }
}

/// Detail column: create a key (Touch ID), then show it exactly once.
struct NewAgentKeyView: View {
    @EnvironmentObject private var model: AppModel
    @State private var name = ""
    @State private var all = true
    @State private var selected: Set<String> = []
    @State private var working = false
    @State private var revealed: RevealedKey?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 12) {
                Text("Neuer Schlüssel").font(.title2.weight(.semibold))
                Text("Mit dem Schlüssel kann sich ein Agent über das MCP-Werkzeug „unlock“ selbst für 60 Minuten freischalten – nur für die gewählten Einträge.")
                    .foregroundStyle(.secondary)
                TextField("Name", text: $name, prompt: Text("z. B. Buzz"))
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 320)
            }
            .padding(20)

            EntryChecklist(all: $all, selected: $selected)

            Divider()
            HStack {
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Schlüssel erstellen") { Task { await create() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || trimmedName.isEmpty || (!all && selected.isEmpty) || !model.brokerRunning)
            }
            .padding(16)
        }
        .sheet(item: $revealed, onDismiss: { revealed = nil }) { key in
            RevealedKeySheet(key: key.value) { revealed = nil }
        }
    }

    private var trimmedName: String { name.trimmingCharacters(in: .whitespaces) }

    private func create() async {
        working = true
        defer { working = false }
        let ids = all ? nil : model.status.entries.map(\.id).filter(selected.contains)
        guard let key = await model.createAgentKey(name: trimmedName, entries: ids) else { return }
        revealed = RevealedKey(value: key)
        name = ""
        all = true
        selected = []
    }
}

struct RevealedKey: Identifiable {
    let id = UUID()
    let value: String
}

struct RevealedKeySheet: View {
    let key: String
    let onClose: () -> Void
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Agentenschlüssel erstellt", systemImage: "key.horizontal.fill")
                .font(.title2.weight(.semibold))
            Text("Nur jetzt sichtbar. Beim Agenten als FINKSAFE_AGENT_KEY in der MCP-Konfiguration hinterlegen.")
            HStack(alignment: .top) {
                Text(key)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color(nsColor: .textBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.secondary.opacity(0.3)))
                Button(copied ? "Kopiert" : "Kopieren") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(key, forType: .string)
                    copied = true
                }
            }
            Text("Beispiel:").font(.caption).foregroundStyle(.secondary)
            Text("FINKSAFE_AGENT_KEY=\(key)")
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Fertig", action: onClose).keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 560)
    }
}
