import SwiftUI

/// Tab „Tresor“: setup, join request with fingerprint, then the synced entries (read-only, ADR 0004).
struct VaultView: View {
    @Environment(SyncModel.self) private var sync
    @Environment(\.scenePhase) private var scenePhase
    @State private var showSettings = false

    var body: some View {
        NavigationStack {
            Group {
                switch sync.phase {
                case .setup: SyncSetupView()
                case .waiting: JoinRequestView()
                case .joined: joined
                }
            }
            .navigationTitle("Tresor")
            .toolbar {
                if sync.phase != .setup {
                    ToolbarItem(placement: .topBarLeading) {
                        Button { showSettings = true } label: { Image(systemName: "gearshape") }
                            .accessibilityLabel("Synchronisation")
                    }
                }
                if sync.items != nil {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button { sync.lock() } label: { Image(systemName: "lock") }
                            .accessibilityLabel("Sperren")
                    }
                }
            }
            .navigationDestination(isPresented: $showSettings) { SyncSettingsView() }
        }
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            await sync.unlockAutomatically()
            while !Task.isCancelled {
                await sync.poll()
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    @ViewBuilder
    private var joined: some View {
        if let problem = sync.problem {
            SyncProblemView(problem: problem)
        } else if let items = sync.items {
            VaultList(items: items)
        } else {
            ContentUnavailableView {
                Label("Tresor gesperrt", systemImage: "lock.fill")
            } description: {
                Text("Die Einträge siehst du nach Face ID. Werte kopierst du einzeln – jedes Mal mit Face ID.")
            } actions: {
                Button {
                    Task { await sync.unlock() }
                } label: {
                    Label("Mit Face ID öffnen", systemImage: "faceid")
                }
                .buttonStyle(.borderedProminent)
                .disabled(sync.isBusy("unlock"))
            }
        }
    }
}

private struct VaultList: View {
    @Environment(SyncModel.self) private var sync
    let items: [VaultItem]
    @State private var search = ""

    var body: some View {
        let shown = items.filter { $0.matches(search.trimmingCharacters(in: .whitespaces)) }
        List {
            if sync.unreadable > 0 {
                Label(sync.unreadable == 1 ? "1 Gerätedatei ist nicht lesbar." : "\(sync.unreadable) Gerätedateien sind nicht lesbar.",
                      systemImage: "exclamationmark.triangle")
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
            ForEach(shown) { item in
                Section {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.name).font(.headline)
                        Text(item.pluginName).font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                    ForEach(item.fields) { FieldRow(item: item, field: $0) }
                }
            }
        }
        .listStyle(.insetGrouped)
        .searchable(text: $search, prompt: "Einträge durchsuchen")
        .refreshable { await sync.unlock() }
        .overlay {
            if items.isEmpty {
                ContentUnavailableView("Noch keine Einträge", systemImage: "tray",
                                       description: Text("Einträge legst du am Mac an. Sie erscheinen hier, sobald der Mac synchronisiert hat."))
            } else if shown.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
        .safeAreaInset(edge: .bottom) {
            if let lastRead = sync.lastRead {
                Text("Gelesen vor \(lastRead, style: .relative) – zum Aktualisieren nach unten ziehen")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .padding(.bottom, 6)
            }
        }
    }
}

private struct FieldRow: View {
    @Environment(SyncModel.self) private var sync
    let item: VaultItem
    let field: VaultItem.Field

    var body: some View {
        if let value = field.value {
            VStack(alignment: .leading, spacing: 3) {
                Text(field.label).font(.caption).foregroundStyle(.secondary)
                Text(value).font(.subheadline).textSelection(.enabled)
            }
        } else {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text(field.label).font(.caption).foregroundStyle(.secondary)
                    Text("••••••••").font(.subheadline).foregroundStyle(.secondary).accessibilityLabel("verborgen")
                }
                Spacer()
                let busy = sync.isBusy("copy:\(item.id)/\(field.key)")
                Button {
                    Task { await sync.copy(item, field: field) }
                } label: {
                    if busy {
                        ProgressView()
                    } else {
                        Label("Kopieren", systemImage: "doc.on.doc")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(busy)
            }
        }
    }
}

/// Folder gone, removed, unreadable, request rejected – with the way out.
struct SyncProblemView: View {
    @Environment(SyncModel.self) private var sync
    let problem: SyncProblem
    @State private var picking = false

    var body: some View {
        ContentUnavailableView {
            Label(problem.title, systemImage: symbol)
        } description: {
            Text(problem.text)
        } actions: {
            switch problem {
            case .folderMissing:
                Button("Ordner neu wählen") { picking = true }
                    .buttonStyle(.borderedProminent)
            case .removed, .unreadable, .requestGone:
                Button(problem == .requestGone ? "Neu anfragen" : "Neu beitreten") { sync.rejoin() }
                    .buttonStyle(.borderedProminent)
            case .notInitialized:
                EmptyView()
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { result in
            if case .success(let url) = result { sync.relocate(url) }
        }
    }

    private var symbol: String {
        switch problem {
        case .folderMissing: "folder.badge.questionmark"
        case .notInitialized: "folder"
        case .requestGone, .removed: "person.crop.circle.badge.xmark"
        case .unreadable: "lock.trianglebadge.exclamationmark"
        }
    }
}
