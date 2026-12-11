import AppKit
import SwiftUI

/// Loaded pages of the audit log for the "Protokoll" view. Kept by RootView so filters and pages survive switching views.
@MainActor
final class AuditFeed: ObservableObject {
    struct Filter: Hashable {
        var agent: String?
        var entry: String?
        /// Only `exec` and `command_*` records („Befehle“).
        var commands = false

        var actions: [String]? { commands ? auditCommandActions : nil }
    }

    static let pageSize = 200

    /// Server-side filter; changing it drops the loaded pages.
    @Published var filter = Filter() {
        didSet {
            guard filter != oldValue else { return }
            records = []
            loaded = false
            reachedEnd = false
        }
    }
    /// Client-side search over detail, entry and agent.
    @Published var search = ""
    @Published var selection: AuditRecord.ID?
    /// Newest first.
    @Published private(set) var records: [AuditRecord] = []
    @Published private(set) var integrity: AuditIntegrity?
    @Published private(set) var brokenAt: Int?
    @Published private(set) var total = 0
    @Published private(set) var agents: [String] = []
    @Published private(set) var loaded = false
    @Published private(set) var failed = false
    @Published private(set) var reachedEnd = false
    @Published private(set) var loadingMore = false

    var visibleRecords: [AuditRecord] {
        let query = search.trimmingCharacters(in: .whitespaces)
        // The broker filters by action too; this keeps the view right while an older broker ignores `actions`.
        let shown = filter.commands ? records.filter { auditCommandActions.contains($0.action) } : records
        return query.isEmpty ? shown : shown.filter { $0.matches(query) }
    }

    var selectedRecord: AuditRecord? {
        guard let selection else { return nil }
        return records.first { $0.seq == selection }
    }

    /// Fetches the newest page and prepends what is new.
    func refresh(_ model: AppModel) async {
        let filter = filter
        guard let page = await model.auditLog(limit: Self.pageSize, entry: filter.entry, agent: filter.agent,
                                              actions: filter.actions) else {
            if !Task.isCancelled, !loaded { failed = true }
            return
        }
        guard filter == self.filter else { return }
        apply(page)
        let newest = records.first?.seq ?? 0
        if !loaded || (page.records.first?.seq ?? 0) < newest {
            // First page, or the log was replaced (seq went back).
            records = page.records
            reachedEnd = page.records.count < Self.pageSize
        } else {
            let fresh = page.records.filter { $0.seq > newest }
            if fresh.count == Self.pageSize {
                // More new records than one page: the gap to the loaded ones cannot be closed, start over.
                records = fresh
                reachedEnd = false
            } else if !fresh.isEmpty {
                records = fresh + records
            }
        }
        loaded = true
    }

    /// Fetches the page before the oldest loaded record.
    func loadMore(_ model: AppModel) async {
        guard let oldest = records.last?.seq, !loadingMore, !reachedEnd else { return }
        loadingMore = true
        defer { loadingMore = false }
        let filter = filter
        guard let page = await model.auditLog(limit: Self.pageSize, beforeSeq: oldest, entry: filter.entry, agent: filter.agent,
                                              actions: filter.actions),
              filter == self.filter else { return }
        apply(page)
        let current = records.last?.seq ?? oldest
        records += page.records.filter { $0.seq < current }
        if page.records.count < Self.pageSize { reachedEnd = true }
    }

    private func apply(_ page: AuditPage) {
        failed = false
        if integrity != page.integrity { integrity = page.integrity }
        if brokenAt != page.brokenAt { brokenAt = page.brokenAt }
        if total != page.total { total = page.total }
        if agents != page.agents { agents = page.agents }
    }
}

struct AuditLogView: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var feed: AuditFeed

    var body: some View {
        Table(feed.visibleRecords, selection: $feed.selection) {
            TableColumn("Zeit") { record in
                Text(auditShortTime(record)).monospacedDigit()
            }
            .width(min: 95, ideal: 105)
            TableColumn("Agent") { record in
                AuditActorLabel(actor: record.actor)
            }
            .width(min: 90, ideal: 150)
            TableColumn("Aktion") { record in
                Text(auditActionLabel(record.action))
            }
            .width(min: 90, ideal: 150)
            TableColumn("Eintrag") { record in
                Text(record.entryName ?? "–").foregroundStyle(record.entryName == nil ? .tertiary : .primary)
            }
            .width(min: 60, ideal: 110)
            TableColumn("Details") { record in
                Text(record.detail ?? "").help(record.detail ?? "")
            }
            .width(min: 80, ideal: 180)
            TableColumn("Ergebnis") { record in
                AuditResultText(result: record.result)
            }
            .width(min: 60, ideal: 80)
            TableColumn("Dauer") { record in
                Text(auditDuration(record.durationMs)).monospacedDigit()
            }
            .width(min: 50, ideal: 65)
        }
        .searchable(text: $feed.search, prompt: "Protokoll durchsuchen")
        .safeAreaInset(edge: .top, spacing: 0) {
            AuditIntegrityBar(feed: feed)
        }
        .overlay { emptyState }
        .toolbar {
            ToolbarItemGroup {
                Picker("Aktionen", selection: $feed.filter.commands) {
                    Text("Alle Aktionen").tag(false)
                    Text("Befehle").tag(true)
                }
                .help("Nur ausgeführte, gemerkte und vergessene Befehle zeigen")
                Picker("Agent", selection: $feed.filter.agent) {
                    Text("Alle Agenten").tag(String?.none)
                    ForEach(agentChoices, id: \.self) { Text($0).tag(String?.some($0)) }
                }
                .help("Nach Agent filtern")
                Picker("Eintrag", selection: $feed.filter.entry) {
                    Text("Alle Einträge").tag(String?.none)
                    ForEach(entryChoices, id: \.id) { Text($0.name).tag(String?.some($0.id)) }
                }
                .help("Nach Eintrag filtern")
                Button {
                    Task { await feed.loadMore(model) }
                } label: {
                    Label("Mehr laden", systemImage: "arrow.down.doc")
                }
                .help("Ältere Protokolleinträge laden")
                .disabled(feed.reachedEnd || feed.loadingMore || feed.records.isEmpty || !model.brokerRunning)
            }
        }
        .task(id: feed.filter) {
            while !Task.isCancelled {
                await feed.refresh(model)
                try? await Task.sleep(for: .seconds(AppModel.auditInterval))
            }
        }
    }

    @ViewBuilder
    private var emptyState: some View {
        if feed.visibleRecords.isEmpty {
            if !feed.search.isEmpty {
                ContentUnavailableView.search(text: feed.search)
            } else if feed.failed {
                ContentUnavailableView("Protokoll nicht verfügbar", systemImage: "exclamationmark.triangle",
                                       description: Text("Der Broker hat das Protokoll nicht geliefert."))
            } else if feed.loaded {
                ContentUnavailableView("Keine Protokolleinträge", systemImage: "list.bullet.rectangle")
            } else {
                ProgressView()
            }
        }
    }

    /// Agents from the reply; the current choice stays selectable even if it is no longer listed.
    private var agentChoices: [String] {
        guard let agent = feed.filter.agent, !feed.agents.contains(agent) else { return feed.agents }
        return feed.agents + [agent]
    }

    private var entryChoices: [(id: String, name: String)] {
        var choices = model.status.entries
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            .map { (id: $0.id, name: $0.name) }
        if let entry = feed.filter.entry, !choices.contains(where: { $0.id == entry }) {
            choices.append((id: entry, name: entry))
        }
        return choices
    }
}

struct AuditIntegrityBar: View {
    @ObservedObject var feed: AuditFeed

    var body: some View {
        HStack(spacing: 8) {
            if let integrity = feed.integrity {
                Label(text(integrity), systemImage: symbol(integrity))
                    .foregroundStyle(color(integrity))
                    .fontWeight(.medium)
            }
            Spacer()
            if feed.loaded {
                Text("\(feed.records.count) geladen · \(feed.total) insgesamt")
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .font(.callout)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(.bar)
    }

    private func text(_ integrity: AuditIntegrity) -> String {
        switch integrity {
        case .ok: return "Protokoll unverändert"
        case .broken: return "Protokoll wurde verändert" + (feed.brokenAt.map { " (ab Eintrag \($0))" } ?? "")
        case .unknown: return "Integrität unbekannt (Tresor nicht lesbar)"
        }
    }

    private func symbol(_ integrity: AuditIntegrity) -> String {
        switch integrity {
        case .ok: return "checkmark.shield.fill"
        case .broken: return "exclamationmark.shield.fill"
        case .unknown: return "questionmark.circle"
        }
    }

    private func color(_ integrity: AuditIntegrity) -> Color {
        switch integrity {
        case .ok: return .green
        case .broken: return .red
        case .unknown: return .secondary
        }
    }
}

/// Agent name with its verification state; app actions show the app icon.
struct AuditActorLabel: View {
    let actor: AuditRecord.Actor

    var body: some View {
        HStack(spacing: 4) {
            if actor.isApp {
                Image(nsImage: NSApplication.shared.applicationIconImage)
                    .resizable()
                    .frame(width: 14, height: 14)
                Text(actor.name)
            } else {
                Text(actor.name).lineLimit(1)
                if actor.verified {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                        .help("Verifiziert per Agentenschlüssel")
                } else {
                    Text("nicht verifiziert")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
    }
}

struct AuditResultText: View {
    let result: String?

    var body: some View {
        if let result {
            Text(result).foregroundStyle(auditResultColor(result) ?? .primary)
        } else {
            Text("–").foregroundStyle(.tertiary)
        }
    }
}

struct AuditRecordDetailView: View {
    let record: AuditRecord

    var body: some View {
        Form {
            Section {
                row("Zeit", auditFullTime(record)).help(record.rawTime)
                row("Laufende Nummer", "\(record.seq)")
                LabeledContent("Aktion") {
                    Text(auditActionLabel(record.action)) + Text("  \(record.action)").foregroundColor(.secondary)
                }
                LabeledContent("Eintrag") {
                    if let id = record.entryID {
                        Text(record.entryName ?? id) + Text(record.entryName == id ? "" : "  \(id)").foregroundColor(.secondary)
                    } else {
                        Text("–")
                    }
                }
                row("Details", record.detail)
                LabeledContent("Ergebnis") { AuditResultText(result: record.result) }
                row("Dauer", record.durationMs == nil ? nil : auditDuration(record.durationMs))
            }
            Section(record.actor.isApp ? "Ausgelöst von" : "Agent") {
                LabeledContent("Name") { AuditActorLabel(actor: record.actor) }
                if !record.actor.isApp {
                    row("Verifiziert", record.actor.verified ? "ja, per Agentenschlüssel" : "nein")
                    row("Client", record.actor.client)
                    row("Prozess", record.actor.process)
                    row("PID", record.actor.pid.map(String.init))
                    row("Über", via)
                }
            }
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }

    private var via: String? {
        switch record.actor.via {
        case "local": return "lokal (Host)"
        case "sandbox": return "Sandbox (Gateway)"
        default: return record.actor.via
        }
    }

    private func row(_ label: String, _ value: String?) -> some View {
        LabeledContent(label) {
            Text(value ?? "–").foregroundStyle(value == nil ? .tertiary : .primary)
        }
    }
}

/// The 5 newest audit records of one entry, refreshed every 5 s while shown.
struct EntryRecentActivity: View {
    @EnvironmentObject private var model: AppModel
    let entryID: String

    @State private var records: [AuditRecord]?

    private static let refreshInterval: Duration = .seconds(5)

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Letzte Aktivität").font(.headline)
            if let records {
                if records.isEmpty {
                    Text("Noch keine Aktivität").foregroundStyle(.secondary)
                } else {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(records.enumerated()), id: \.element.seq) { index, record in
                            if index > 0 { Divider() }
                            row(record)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 7)
                        }
                    }
                    .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.2)))
                }
            } else {
                ProgressView().controlSize(.small)
            }
        }
        .task(id: entryID) {
            while !Task.isCancelled {
                if let page = await model.auditLog(limit: 5, entry: entryID), page.records != records {
                    records = page.records
                }
                try? await Task.sleep(for: Self.refreshInterval)
            }
        }
    }

    private func row(_ record: AuditRecord) -> some View {
        HStack(spacing: 10) {
            Text(auditShortTime(record))
                .monospacedDigit()
                .foregroundStyle(.secondary)
            AuditActorLabel(actor: record.actor)
            Text(auditActionLabel(record.action))
            if let detail = record.detail {
                Text(detail).foregroundStyle(.secondary).lineLimit(1).help(detail)
            }
            Spacer(minLength: 4)
            AuditResultText(result: record.result)
        }
        .font(.callout)
    }
}
