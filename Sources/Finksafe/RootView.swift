import SwiftUI

enum SidebarItem: Hashable {
    case all
    case plugin(String)
    case grants
    case agentKeys
    case auditLog
    case toolbox
    case remote
    case sync
}

enum EditorRequest: Identifiable {
    case new
    case edit(Entry)

    var id: String {
        switch self {
        case .new: return "new"
        case .edit(let entry): return "edit-\(entry.id)"
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var updates: UpdateModel
    @State private var sidebar: SidebarItem? = .all
    @State private var selectedEntryID: String?
    @State private var search = ""
    @State private var editor: EditorRequest?
    @StateObject private var auditFeed = AuditFeed()
    @StateObject private var toolboxFeed = ToolboxFeed()

    var body: some View {
        NavigationSplitView {
            SidebarView(selection: $sidebar)
                .navigationSplitViewColumnWidth(min: 200, ideal: 220, max: 300)
        } content: {
            content
                .navigationSplitViewColumnWidth(min: isAuditLog ? 480 : 260, ideal: isAuditLog ? 640 : 300,
                                                max: isAuditLog ? 1400 : 420)
        } detail: {
            detail
                .safeAreaInset(edge: .top) {
                    VStack(spacing: 0) {
                        EmergencyBanner()
                        VaultBanner()
                        PendingRequestBanner()
                    }
                }
        }
        .sheet(item: $editor) { request in
            EntryEditorView(request: request) { savedID in
                if case .plugin(let pluginID) = sidebar, model.status.entry(savedID)?.plugin != pluginID {
                    sidebar = .all
                }
                selectedEntryID = savedID
            }
            .environmentObject(model)
        }
        .overlay(alignment: .bottom) { NoticeBanner() }
        .alert("Not-Aus auslösen?", isPresented: $model.confirmEmergency) {
            Button("Not-Aus auslösen", role: .destructive) { Task { await model.triggerEmergency() } }
            // Recto draft: „Abbrechen“ is the default button, Return does not trigger the Not-Aus.
            Button("Abbrechen", role: .cancel) {}
                .keyboardShortcut(.defaultAction)
        } message: {
            Text("Jede Finksafe-Instanz sperrt sofort: Freigaben enden, laufende Anfragen und Befehle brechen ab, offene Anfragen werden abgelehnt. Aufheben geht nur mit Touch ID, Face ID oder als Admin auf Linux.")
        }
        .sheet(isPresented: $updates.showSheet) {
            UpdateSheet().environmentObject(updates)
        }
        .alert(updates.alert ?? "", isPresented: Binding(
            get: { updates.alert != nil },
            set: { if !$0 { updates.alert = nil } }
        )) {
            Button("OK") { updates.alert = nil }
        }
        .onChange(of: model.status.entries) { _, entries in
            if case .plugin(let pluginID) = sidebar, !entries.contains(where: { $0.plugin == pluginID }) {
                sidebar = .all
            }
            if let id = selectedEntryID, !entries.contains(where: { $0.id == id }) {
                selectedEntryID = nil
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch sidebar ?? .all {
        case .all, .plugin:
            EntryListView(entries: visibleEntries, selection: $selectedEntryID, search: $search)
                .navigationTitle(listTitle)
                .toolbar {
                    ToolbarItem {
                        Button { editor = .new } label: { Label("Neuer Eintrag", systemImage: "plus") }
                            .help("Neuer Eintrag")
                            .disabled(!model.brokerRunning || model.status.plugins.isEmpty || !model.status.vaultReadable)
                    }
                }
        case .grants:
            GrantListView().navigationTitle("Freigaben")
        case .agentKeys:
            AgentKeyListView().navigationTitle("Agentenschlüssel")
        case .auditLog:
            AuditLogView(feed: auditFeed).navigationTitle("Protokoll")
        case .toolbox:
            ToolboxListView(feed: toolboxFeed).navigationTitle("Werkzeugkasten")
        case .remote:
            RemoteCredentialListView().navigationTitle("Fernfreigabe")
        case .sync:
            SyncDeviceListView().navigationTitle("Synchronisation")
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch sidebar ?? .all {
        case .all, .plugin:
            if let id = selectedEntryID, let entry = model.status.entry(id) {
                EntryDetailView(entry: entry) { editor = .edit(entry) }
                    .id(entry.id)
            } else {
                ContentUnavailableView("Kein Eintrag ausgewählt", systemImage: "key.horizontal",
                                       description: Text("Wähle links einen Eintrag oder lege mit „+“ einen neuen an."))
            }
        case .grants:
            GrantFormView()
        case .agentKeys:
            NewAgentKeyView()
        case .auditLog:
            if let record = auditFeed.selectedRecord {
                AuditRecordDetailView(record: record)
            } else {
                ContentUnavailableView("Kein Protokolleintrag ausgewählt", systemImage: "list.bullet.rectangle",
                                       description: Text("Wähle links eine Zeile, um alle Angaben zu sehen."))
            }
        case .toolbox:
            if let tool = toolboxFeed.selectedTool {
                ToolDetailView(tool: tool)
            } else {
                ContentUnavailableView("Kein Werkzeug ausgewählt", systemImage: "wrench.and.screwdriver",
                                       description: Text("Agenten führen damit Befehle aus; Finksafe übergibt die Zugangsdaten."))
            }
        case .remote:
            RemoteSetupView()
        case .sync:
            SyncSetupView()
        }
    }

    private var isAuditLog: Bool { sidebar == .auditLog }

    private var listTitle: String {
        if case .plugin(let id) = sidebar { return model.status.plugin(id)?.name ?? id }
        return "Alle Einträge"
    }

    private var visibleEntries: [Entry] {
        var entries = model.status.entries
        if case .plugin(let id) = sidebar { entries = entries.filter { $0.plugin == id } }
        let query = search.trimmingCharacters(in: .whitespaces)
        if !query.isEmpty {
            entries = entries.filter { entry in
                let plugin = model.status.plugin(entry.plugin)
                return [entry.name, plugin?.name ?? entry.plugin, entry.identifier(plugin: plugin) ?? ""]
                    .contains { $0.localizedCaseInsensitiveContains(query) }
            }
        }
        return entries.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}

struct SidebarView: View {
    @EnvironmentObject private var model: AppModel
    @Binding var selection: SidebarItem?

    var body: some View {
        List(selection: $selection) {
            Section {
                Label {
                    HStack {
                        Text("Alle Einträge")
                        Spacer()
                        Text("\(model.status.entries.count)").foregroundStyle(.secondary).monospacedDigit()
                    }
                } icon: {
                    Image(systemName: "square.grid.2x2")
                }
                .tag(SidebarItem.all)
            }
            Section("Plugins") {
                ForEach(pluginsWithEntries, id: \.plugin.id) { item in
                    Label {
                        HStack {
                            Text(item.plugin.name)
                            Spacer()
                            Text("\(item.count)").foregroundStyle(.secondary).monospacedDigit()
                        }
                    } icon: {
                        Image(systemName: item.plugin.symbol)
                    }
                    .tag(SidebarItem.plugin(item.plugin.id))
                }
            }
            Section("Zugriff") {
                Label("Freigaben", systemImage: "lock.open").tag(SidebarItem.grants)
                Label("Agentenschlüssel", systemImage: "key.horizontal").tag(SidebarItem.agentKeys)
                Label("Protokoll", systemImage: "list.bullet.rectangle").tag(SidebarItem.auditLog)
                Label("Werkzeugkasten", systemImage: "wrench.and.screwdriver").tag(SidebarItem.toolbox)
                Label("Fernfreigabe", systemImage: "iphone.radiowaves.left.and.right")
                    .badge(model.status.pendingRequests.count)
                    .tag(SidebarItem.remote)
            }
            Section("Geräte") {
                Label("Synchronisation", systemImage: "arrow.triangle.2.circlepath")
                    .badge(model.status.sync?.joined == true ? model.status.sync?.pending.count ?? 0 : 0)
                    .tag(SidebarItem.sync)
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) { SidebarFooter() }
    }

    private var pluginsWithEntries: [(plugin: Plugin, count: Int)] {
        model.status.plugins.compactMap { plugin in
            let count = model.status.entries.filter { $0.plugin == plugin.id }.count
            return count > 0 ? (plugin, count) : nil
        }
        .sorted { $0.plugin.name.localizedStandardCompare($1.plugin.name) == .orderedAscending }
    }
}

struct SidebarFooter: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var updates: UpdateModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            LockPill()
            HStack(spacing: 6) {
                Button {
                    Task { await model.lock() }
                } label: {
                    Label("Jetzt sperren", systemImage: "lock")
                        .frame(maxWidth: .infinity)
                }
                .disabled(model.status.grants.isEmpty || !model.brokerRunning)
                // Always usable, also without any grant: the Not-Aus also ends requests and commands on every instance.
                Button {
                    model.confirmEmergency = true
                } label: {
                    Label("Not-Aus", systemImage: "exclamationmark.octagon.fill")
                        .fontWeight(.semibold)
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .help("Sperrt sofort alle Finksafe-Instanzen des Verbunds")
            }
            if let stop = model.status.emergency, stop.active {
                Text(stop.footer)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .help(stop.footer)
            } else if let activity = model.status.lastActivity {
                Text(activity.text)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .help(activity.text)
            }
            HStack(spacing: 6) {
                Circle()
                    .fill(model.brokerRunning ? Color.green : Color.red)
                    .frame(width: 7, height: 7)
                Text("Broker \(model.brokerText)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            if !model.brokerRunning {
                Button("Dienst neu starten") { model.startBroker() }
                    .controlSize(.small)
            }
            UpdatePill()
            Text("Version \(updates.currentVersionText)")
                .font(.caption2)
                .foregroundStyle(.tertiary)
        }
        .padding(12)
        .background(.bar)
    }
}

struct LockPill: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        if model.brokerRunning && model.status.emergencyActive {
            capsule(Label("Not-Aus aktiv", systemImage: "exclamationmark.octagon.fill"), color: .red)
        } else {
            let open = model.brokerRunning && !model.status.grants.isEmpty
            capsule(HStack(spacing: 6) {
                Image(systemName: open ? "lock.open.fill" : "lock.fill")
                if open {
                    Text("\(model.status.grantedCount) freigegeben · \(formatClock(model.status.maxRemaining ?? 0))")
                        .monospacedDigit()
                } else {
                    Text("Gesperrt")
                }
            }, color: open ? .green : .secondary)
        }
    }

    private func capsule(_ content: some View, color: Color) -> some View {
        content
            .font(.callout.weight(.medium))
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .foregroundStyle(color)
            .background(Capsule().fill(color.opacity(0.15)))
    }
}

struct NoticeBanner: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ZStack {
            if let notice = model.notice {
                HStack(spacing: 8) {
                    Image(systemName: symbol(notice.tone))
                        .foregroundStyle(color(notice.tone))
                    Text(notice.text)
                    Button {
                        model.notice = nil
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .buttonStyle(.borderless)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.regularMaterial, in: Capsule())
                .shadow(radius: 4)
                .padding(.bottom, 16)
                .transition(.move(edge: .bottom).combined(with: .opacity))
                .task(id: notice.id) {
                    try? await Task.sleep(for: .seconds(6))
                    if model.notice?.id == notice.id { model.notice = nil }
                }
            }
        }
        .animation(.easeInOut(duration: 0.2), value: model.notice)
    }

    private func symbol(_ tone: AppModel.Notice.Tone) -> String {
        switch tone {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .failure: return "exclamationmark.triangle.fill"
        }
    }

    private func color(_ tone: AppModel.Notice.Tone) -> Color {
        switch tone {
        case .info: return .accentColor
        case .success: return .green
        case .failure: return .orange
        }
    }
}

/// Rounded square with the entry's initial in a color derived from its name.
struct Avatar: View {
    let name: String
    var size: CGFloat = 32

    private static let palette: [Color] = [.blue, .purple, .pink, .red, .orange, .green, .teal, .indigo, .brown, .mint]

    var body: some View {
        let initial = name.trimmingCharacters(in: .whitespaces).first.map { String($0).uppercased() } ?? "?"
        RoundedRectangle(cornerRadius: size * 0.25, style: .continuous)
            .fill(color.gradient)
            .frame(width: size, height: size)
            .overlay(Text(initial).font(.system(size: size * 0.48, weight: .semibold)).foregroundStyle(.white))
    }

    private var color: Color {
        // Stable across launches (String.hashValue is seeded per process).
        let sum = name.unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0xFFFF }
        return Self.palette[sum % Self.palette.count]
    }
}

/// Shown while the broker cannot read the vault (macOS no longer trusts a re-signed broker for the keychain item).
struct VaultBanner: View {
    @EnvironmentObject private var model: AppModel
    @State private var working = false

    var body: some View {
        if model.brokerRunning && !model.status.vaultReadable {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.lock.fill")
                    .font(.title2)
                    .foregroundStyle(.white)
                Text("Tresor nicht lesbar – nach einem Neubau oder Signaturwechsel muss macOS den Zugriff erlauben.")
                    .fontWeight(.medium)
                    .foregroundStyle(.white)
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Tresor freigeben …") {
                    Task {
                        working = true
                        await model.reloadVault()
                        working = false
                    }
                }
                .disabled(working)
            }
            .padding(12)
            .background(Color.red.gradient)
        }
    }
}

/// Shown while the Not-Aus is active: since when, who triggered it, every instance with its state, „Aufheben …“ (Touch ID).
struct EmergencyBanner: View {
    @EnvironmentObject private var model: AppModel
    @State private var working = false

    var body: some View {
        if model.brokerRunning, let stop = model.status.emergency, stop.active {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    Image(systemName: "exclamationmark.octagon.fill")
                        .font(.title)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(stop.title)
                            .fontWeight(.bold)
                        Text("Alle Instanzen sind gesperrt. Kein Agent kommt an Zugänge, bis ein Mensch den Not-Aus aufhebt.")
                            .font(.callout)
                            .opacity(0.92)
                    }
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    Button("Aufheben …") {
                        Task {
                            working = true
                            await model.liftEmergency()
                            working = false
                        }
                    }
                    .foregroundStyle(.primary)
                    .disabled(working)
                }
                .foregroundStyle(.white)
                if !stop.instances.isEmpty {
                    ChipFlow(spacing: 6) {
                        ForEach(stop.instances) { instance in
                            EmergencyInstanceChip(instance: instance)
                        }
                    }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red)
        }
    }
}

/// One instance of the Verbund in the Not-Aus banner: green when confirmed, orange while not reached.
struct EmergencyInstanceChip: View {
    let instance: EmergencyInstanceStatus

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: instance.confirmed ? "checkmark.circle.fill" : "clock.fill")
                .foregroundStyle(instance.confirmed ? Color.green : Color.orange)
            Text(instance.name)
                .foregroundStyle(.primary)
            Text(instance.stateText)
                .foregroundStyle(.secondary)
        }
        .font(.caption)
        .lineLimit(1)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(Capsule().fill(Color(nsColor: .controlBackgroundColor)))
    }
}

/// Left to right, wrapping into a new row when the next view does not fit.
struct ChipFlow: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width ?? .infinity, subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let frames = arrange(width: bounds.width, subviews).frames
        for (subview, frame) in zip(subviews, frames) {
            subview.place(at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY), proposal: ProposedViewSize(frame.size))
        }
    }

    private func arrange(width: CGFloat, _ subviews: Subviews) -> (frames: [CGRect], size: CGSize) {
        var frames: [CGRect] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var maxX: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
            maxX = max(maxX, x - spacing)
        }
        return (frames, CGSize(width: maxX, height: y + rowHeight))
    }
}
