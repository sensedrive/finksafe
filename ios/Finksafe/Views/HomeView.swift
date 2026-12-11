import SwiftUI

struct HomeView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var grantDraft: GrantDraft?
    @State private var showSettings = false
    @State private var confirmLock = false

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Group {
                if let status = model.status {
                    list(status)
                } else if let error = model.connectionError {
                    unreachable(error)
                } else {
                    ProgressView("Verbinde mit dem Mac …")
                }
            }
            .navigationTitle("Finksafe")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { showSettings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Einstellungen")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { grantDraft = GrantDraft(selection: []) } label: { Image(systemName: "plus") }
                        .accessibilityLabel("Einträge freigeben")
                        .disabled(model.status?.entries.isEmpty ?? true)
                }
            }
            .navigationDestination(isPresented: $showSettings) { SettingsView() }
            .sheet(item: $grantDraft) { GrantSheet(draft: $0) }
            .sheet(item: $model.focus) { RequestSheet(focus: $0) }
            .confirmationDialog("Alle Freigaben beenden?", isPresented: $confirmLock, titleVisibility: .visible) {
                Button("Alles sperren", role: .destructive) { Task { await model.lock() } }
            } message: {
                Text("Laufende Freigaben enden sofort. Agenten brauchen danach eine neue Freigabe.")
            }
        }
        .task(id: scenePhase) {
            // Poll while on screen (inactive too: system alerts, notification center).
            guard scenePhase != .background else { return }
            while !Task.isCancelled {
                await model.refresh()
                try? await Task.sleep(for: .seconds(3))
            }
        }
        #if DEBUG
        .task { openDemoScreen() }
        #endif
    }

    /// „Mac nicht erreichbar“ with the Not-Aus on top: it then goes directly to the other instances.
    private func unreachable(_ error: String) -> some View {
        List {
            EmergencySection()
            Section {
                ContentUnavailableView {
                    Label("Mac nicht erreichbar", systemImage: "wifi.exclamationmark")
                } description: {
                    Text(error)
                } actions: {
                    // Bordered: in a list row, plain buttons would all fire on one tap.
                    Button("Erneut versuchen") { Task { await model.refresh() } }
                        .buttonStyle(.bordered)
                    if model.deviceUnknown {
                        Button("Neu koppeln", role: .destructive) { model.forget() }
                            .buttonStyle(.bordered)
                    }
                }
                .listRowBackground(Color.clear)
            } footer: {
                if !model.deviceUnknown {
                    Text(EmergencyText.unreachableHint(model.knownInstances))
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await model.refresh() }
    }

    private func list(_ status: DeviceStatus) -> some View {
        List {
            EmergencySection()

            Section {
                if status.pending.isEmpty {
                    Label("Keine offenen Anfragen", systemImage: "checkmark.shield")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(status.pending) { RequestCard(request: $0) }
                }
            } header: {
                connectionLine(status)
            }

            Section {
                if status.grants.isEmpty {
                    Label("Nichts freigegeben", systemImage: "lock.fill")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(status.grants) { grantRow($0) }
                }
                Button(role: .destructive) {
                    confirmLock = true
                } label: {
                    HStack {
                        Spacer()
                        if model.isBusy("lock") {
                            ProgressView()
                        } else {
                            HStack(spacing: 8) {
                                Image(systemName: "lock.fill")
                                Text("Alles sperren")
                            }
                        }
                        Spacer()
                    }
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.red)
                }
                .disabled(model.isBusy("lock"))
            } header: {
                Text("Laufende Freigaben")
            }

            Section {
                ForEach(status.entries.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }) { entry in
                    Button {
                        grantDraft = GrantDraft(selection: [entry.id])
                    } label: {
                        entryRow(entry)
                    }
                    .foregroundStyle(.primary)
                }
            } header: {
                Text("Einträge")
            } footer: {
                if !status.entries.isEmpty {
                    Text("Tippe auf einen Eintrag, um ihn ohne Anfrage freizugeben.")
                }
            }

            if !status.activity.isEmpty {
                Section("Aktivität") {
                    ForEach(Array(status.activity.enumerated()), id: \.offset) { ActivityRow(record: $0.element) }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await model.refresh() }
        .animation(.default, value: status.pending.map(\.id))
        .animation(.default, value: status.grants.map(\.id))
    }

    private func connectionLine(_ status: DeviceStatus) -> some View {
        HStack(spacing: 6) {
            Circle()
                .fill(model.connectionError == nil ? Color.green : Color.red)
                .frame(width: 7, height: 7)
            Text(model.connectionError ?? "Verbunden mit \(status.mac)")
                .lineLimit(2)
        }
        .font(.footnote)
        .textCase(nil)
        .foregroundStyle(model.connectionError == nil ? Color.secondary : Color.red)
        .padding(.bottom, 4)
    }

    private func grantRow(_ grant: DeviceStatus.Grant) -> some View {
        HStack(spacing: 12) {
            EntryIcon(granted: true)
            VStack(alignment: .leading, spacing: 2) {
                Text(grant.entries.map { $0.joined(separator: ", ") } ?? "Alle Einträge")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(2)
                if !grant.source.isEmpty {
                    Text(grant.source)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 8)
            CountdownBadge(deadline: model.deadline(grant.remaining), tint: .green, symbol: "hourglass")
        }
    }

    private func entryRow(_ entry: DeviceStatus.Entry) -> some View {
        HStack(spacing: 12) {
            EntryIcon(granted: entry.granted)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name)
                Text(entry.pluginName ?? entry.plugin)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            if entry.granted, let remaining = entry.remaining {
                Countdown(deadline: model.deadline(remaining))
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.green)
            }
        }
        .contentShape(Rectangle())
    }

    #if DEBUG
    /// `-demoScreen request|command|grant|settings|notaus` for screenshots (`notaus`: set up by DemoBackend).
    private func openDemoScreen() {
        guard model.isDemo, let screen = UserDefaults.standard.string(forKey: "demoScreen") else { return }
        switch screen {
        case "request": model.focus = AppModel.RequestFocus(id: "r1", approve: false)
        case "command": model.focus = AppModel.RequestFocus(id: "r2", approve: false)
        case "grant": grantDraft = GrantDraft(selection: ["e2", "e4"])
        case "settings": showSettings = true
        default: break
        }
    }
    #endif
}
