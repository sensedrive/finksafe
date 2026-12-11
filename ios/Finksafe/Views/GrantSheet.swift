import SwiftUI

struct GrantDraft: Identifiable {
    let id = UUID()
    var selection: Set<String>
}

/// Grant entries without an agent request, for a fixed time, after Face ID.
struct GrantSheet: View {
    static let durations = [5, 15, 30, 60]

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var selection: Set<String>
    @State private var minutes = 15

    init(draft: GrantDraft) {
        _selection = State(initialValue: draft.selection)
    }

    private var entries: [DeviceStatus.Entry] {
        (model.status?.entries ?? []).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        let busy = model.isBusy("grant")
        NavigationStack {
            Form {
                Section {
                    ForEach(entries) { entry in
                        Button {
                            if selection.contains(entry.id) { selection.remove(entry.id) } else { selection.insert(entry.id) }
                        } label: {
                            row(entry)
                        }
                        .foregroundStyle(.primary)
                    }
                } header: {
                    Text("Einträge")
                }

                Section {
                    Picker("Dauer", selection: $minutes) {
                        ForEach(Self.durations, id: \.self) { Text("\($0) Min.").tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                } header: {
                    Text("Dauer")
                } footer: {
                    Text("Die Freigabe endet nach \(minutes) Minuten von selbst und wird nicht verlängert. Mit „Alles sperren“ beendest du sie früher.")
                }
            }
            .navigationTitle("Einträge freigeben")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Abbrechen") { dismiss() }
                }
            }
            .safeAreaInset(edge: .bottom) {
                Button {
                    Task {
                        if await model.grant(entries: Array(selection), minutes: minutes) { dismiss() }
                    }
                } label: {
                    HStack(spacing: 6) {
                        if busy { ProgressView().tint(.white) } else { Image(systemName: "faceid") }
                        Text(selection.isEmpty ? "Einträge wählen" : "Mit Face ID freigeben")
                    }
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(selection.isEmpty || busy)
                .padding(.horizontal, 20)
                .padding(.vertical, 12)
                .background(.bar)
            }
        }
    }

    private func row(_ entry: DeviceStatus.Entry) -> some View {
        let selected = selection.contains(entry.id)
        return HStack(spacing: 12) {
            EntryIcon(granted: entry.granted)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name)
                HStack(spacing: 4) {
                    Text(entry.pluginName ?? entry.plugin)
                    if entry.granted, let remaining = entry.remaining {
                        Text("· offen,")
                        Countdown(deadline: model.deadline(remaining))
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer()
            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                .font(.title3)
                .foregroundStyle(selected ? Color.accentColor : Color.secondary.opacity(0.5))
        }
        .contentShape(Rectangle())
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
