import SwiftUI

/// Content column: active grants and "Jetzt sperren".
struct GrantListView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        List {
            ForEach(model.status.grants) { grant in
                HStack(spacing: 10) {
                    Image(systemName: grant.source.localizedCaseInsensitiveContains("touch") ? "touchid" : "key.horizontal.fill")
                        .font(.title3)
                        .foregroundStyle(.green)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(grant.source.isEmpty ? "Freigabe" : grant.source).fontWeight(.medium)
                        Text(model.status.entryNames(grant.entries))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    Spacer()
                    Text(formatClock(grant.remaining))
                        .font(.body.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 3)
            }
        }
        .overlay {
            if model.status.grants.isEmpty {
                ContentUnavailableView("Keine aktiven Freigaben", systemImage: "lock.fill",
                                       description: Text("Alle Einträge sind gesperrt."))
            }
        }
        .safeAreaInset(edge: .bottom) {
            Button(role: .destructive) {
                Task { await model.lock() }
            } label: {
                Label("Jetzt sperren", systemImage: "lock").frame(maxWidth: .infinity)
            }
            .controlSize(.large)
            .disabled(model.status.grants.isEmpty || !model.brokerRunning)
            .padding(12)
            .background(.bar)
        }
    }
}

/// Detail column: choose entries and grant them for one hour after Touch ID.
struct GrantFormView: View {
    @EnvironmentObject private var model: AppModel
    @State private var all = false
    @State private var selected: Set<String> = []
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Neue Freigabe").font(.title2.weight(.semibold))
                Text("Der Agent kann die ausgewählten Einträge 60 Minuten lang nutzen, ohne die Geheimnisse zu sehen.")
                    .foregroundStyle(.secondary)
            }
            .padding(20)

            EntryChecklist(all: $all, selected: $selected)

            Divider()
            HStack {
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Ausgewählte für 1 Stunde freigeben") { Task { await grant() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || (!all && selected.isEmpty) || !model.brokerRunning)
            }
            .padding(16)
        }
    }

    private func grant() async {
        working = true
        defer { working = false }
        let ids = all ? nil : model.status.entries.map(\.id).filter(selected.contains)
        let names = ids.map { $0.map { model.status.entry($0)?.name ?? $0 } }
        if await model.grant(ids, reason: grantReason(names)) {
            all = false
            selected = []
        }
    }
}

/// "Alle auswählen" plus one checkbox per entry. With `all` on, the caller sends `null` (covers future entries too).
struct EntryChecklist: View {
    @EnvironmentObject private var model: AppModel
    @Binding var all: Bool
    @Binding var selected: Set<String>

    var body: some View {
        List {
            Toggle(isOn: $all) {
                Text("Alle auswählen").fontWeight(.medium)
            }
            .toggleStyle(.checkbox)
            ForEach(entries) { entry in
                Toggle(isOn: Binding(
                    get: { all || selected.contains(entry.id) },
                    set: { on in
                        if on { selected.insert(entry.id) } else { selected.remove(entry.id) }
                    }
                )) {
                    HStack(spacing: 8) {
                        Avatar(name: entry.name, size: 22)
                        Text(entry.name)
                        Text(model.status.plugin(entry.plugin)?.name ?? entry.plugin)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if entry.granted {
                            Image(systemName: "lock.open.fill").font(.caption).foregroundStyle(.green)
                        }
                    }
                }
                .toggleStyle(.checkbox)
                .disabled(all)
            }
        }
        .onChange(of: model.status.entries) { _, entries in
            selected.formIntersection(entries.map(\.id))
        }
    }

    private var entries: [Entry] {
        model.status.entries.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}
