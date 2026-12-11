import AppKit
import SwiftUI
import SystemConfiguration

/// What syncs and what not; shown in every state of the detail column.
private let syncScopeText = "Synchronisiert werden die Einträge samt Zugangsdaten, die Agentenschlüssel und die Einstellungen der iPhone-App (gekoppelte iPhones, Apple-Push, ntfy) – Ende-zu-Ende verschlüsselt, der Sync-Dienst sieht nur Chiffrat. Freigaben und Protokoll bleiben pro Rechner, ebenso Adresse und Passkeys der Fernfreigabe."

/// Content column: join requests (approve after comparing the code, or reject) and the members of the sync group.
struct SyncDeviceListView: View {
    @EnvironmentObject private var model: AppModel
    @State private var approving: SyncJoinRequest?
    @State private var rejecting: SyncJoinRequest?
    @State private var removing: SyncDevice?

    var body: some View {
        List {
            if let sync, sync.joined, !sync.pending.isEmpty {
                Section("Beitrittsanfragen") {
                    ForEach(sync.pending) { request in
                        joinRequestRow(request)
                    }
                }
            }
            if let sync, !sync.members.isEmpty {
                Section("Geräte im Verbund") {
                    ForEach(sync.members) { device in
                        deviceRow(device, canRemove: sync.joined)
                    }
                }
            }
        }
        .overlay {
            if let sync {
                if !sync.joined && sync.members.isEmpty {
                    ContentUnavailableView("Wartet auf Zulassung", systemImage: "hourglass",
                                           description: Text("Sobald ein Gerät im Verbund diesen Mac zulässt, erscheinen hier alle Geräte."))
                }
            } else {
                ContentUnavailableView("Keine Synchronisation", systemImage: "arrow.triangle.2.circlepath",
                                       description: Text("Rechts einen Sync-Ordner wählen und einen Verbund anlegen oder einem beitreten."))
            }
        }
        .sheet(item: $approving) { request in
            SyncApproveSheet(request: request) { approving = nil }
                .environmentObject(model)
        }
        .confirmationDialog("Anfrage von „\(rejecting?.name ?? "")“ ablehnen?",
                            isPresented: Binding(get: { rejecting != nil }, set: { if !$0 { rejecting = nil } }),
                            presenting: rejecting) { request in
            Button("Ablehnen", role: .destructive) {
                Task { await model.removeSyncMember(id: request.id, name: request.name, pending: true) }
            }
        } message: { _ in
            Text("Das Gerät bekommt keinen Tresorschlüssel und bleibt ausgeschlossen. Zur Sicherheit wird der Tresorschlüssel trotzdem gewechselt.")
        }
        .confirmationDialog("„\(removing?.name ?? "")“ aus dem Verbund entfernen?",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            presenting: removing) { device in
            Button("Entfernen", role: .destructive) {
                Task { await model.removeSyncMember(id: device.id, name: device.name, pending: false) }
            }
        } message: { _ in
            Text("Finksafe erzeugt einen neuen Tresorschlüssel und gibt ihn nur noch den übrigen Geräten; künftige Änderungen kann das entfernte Gerät nicht mehr lesen. Bis jetzt hatte es aber alle Einträge samt Zugangsdaten – ist es verloren oder nicht mehr vertrauenswürdig, ändere die betroffenen Zugangsdaten beim jeweiligen Dienst.")
        }
    }

    private var sync: SyncStatus? { model.status.sync }

    private func joinRequestRow(_ request: SyncJoinRequest) -> some View {
        HStack(spacing: 10) {
            Image(systemName: syncPlatformSymbol(request.platform))
                .font(.title3)
                .foregroundStyle(.orange)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(request.name).fontWeight(.medium)
                Text("\(syncPlatformLabel(request.platform)) · Prüfcode \(request.fingerprint)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Zulassen …") { approving = request }
                .controlSize(.small)
            Button("Ablehnen …", role: .destructive) { rejecting = request }
                .controlSize(.small)
        }
        .disabled(!model.brokerRunning)
        .padding(.vertical, 3)
    }

    private func deviceRow(_ device: SyncDevice, canRemove: Bool) -> some View {
        HStack(spacing: 10) {
            Image(systemName: syncPlatformSymbol(device.platform))
                .font(.title3)
                .foregroundStyle(device.revoked ? AnyShapeStyle(.tertiary) : AnyShapeStyle(.tint))
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(device.name).fontWeight(.medium)
                    if device.isSelf {
                        Text("Dieses Gerät").font(.caption).foregroundStyle(.secondary)
                    }
                    if device.revoked {
                        Text("entfernt").font(.caption).foregroundStyle(.red)
                    }
                }
                Text("\(syncPlatformLabel(device.platform)) · \(device.fingerprint)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Text(device.lastSeen.map { "Zuletzt abgeglichen \(formatRelative($0))" } ?? "Noch nicht abgeglichen")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            Spacer()
            if canRemove && !device.isSelf && !device.revoked {
                Button("Entfernen …", role: .destructive) { removing = device }
                    .controlSize(.small)
                    .disabled(!model.brokerRunning)
            }
        }
        .padding(.vertical, 3)
    }
}

/// Shows the joining device's code big, so the user compares it with the code on that device before approving.
struct SyncApproveSheet: View {
    @EnvironmentObject private var model: AppModel
    let request: SyncJoinRequest
    let onClose: () -> Void
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("„\(request.name)“ zulassen", systemImage: syncPlatformSymbol(request.platform))
                .font(.title2.weight(.semibold))
            Text("Auf dem neuen Gerät steht unter „Synchronisation“ ein Prüfcode. Vergleiche ihn Zeichen für Zeichen mit diesem:")
                .fixedSize(horizontal: false, vertical: true)
            FingerprintText(request.fingerprint)
            Text("Nur wenn beide Codes übereinstimmen, zulassen. Das Gerät bekommt dann den Tresorschlüssel und damit alle Einträge samt Zugangsdaten. Stimmen sie nicht überein, hat sich ein fremdes Gerät eingetragen – dann ablehnen.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Abbrechen", action: onClose)
                    .keyboardShortcut(.cancelAction)
                Button("Codes stimmen überein – zulassen") { Task { await approve() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || !model.brokerRunning)
            }
        }
        .padding(24)
        .frame(width: 480)
    }

    private func approve() async {
        working = true
        defer { working = false }
        if await model.approveSyncMember(request) { onClose() }
    }
}

/// Large, selectable fingerprint "ABCD-EFGH-IJKL".
struct FingerprintText: View {
    let fingerprint: String

    init(_ fingerprint: String) { self.fingerprint = fingerprint }

    var body: some View {
        Text(fingerprint)
            .font(.system(size: 34, weight: .semibold, design: .monospaced))
            .textSelection(.enabled)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
    }
}

/// Detail column: set up (create or join), wait for approval, or the state of an active sync.
struct SyncSetupView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Synchronisation").font(.title2.weight(.semibold))
                    Text(syncScopeText)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let sync = model.status.sync {
                    if sync.joined {
                        SyncActiveView(sync: sync)
                    } else {
                        SyncWaitingView(sync: sync)
                    }
                } else {
                    SyncStartView()
                }
            }
            .padding(20)
            .frame(maxWidth: 640, alignment: .leading)
        }
    }
}

/// Folder and device name, then „Neuen Verbund anlegen“ or „Einem Verbund beitreten“.
private struct SyncStartView: View {
    @EnvironmentObject private var model: AppModel
    @State private var folder: URL? = iCloudSyncFolder
    @State private var name = computerName
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Sync-Ordner").font(.headline)
                    Text("Ein Ordner, den ein Sync-Dienst auf alle Geräte bringt – iCloud Drive, Syncthing, Dropbox … Jedes Gerät schreibt dort nur seine eigene verschlüsselte Datei.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Image(systemName: "folder")
                        Text(folder.map(displayPath) ?? "Kein Ordner gewählt")
                            .foregroundStyle(folder == nil ? .secondary : .primary)
                            .lineLimit(2)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Spacer()
                        Button("Ordner wählen …") { chooseFolder() }
                    }
                    if let folder {
                        Label(folderHint(folder), systemImage: hasMarker(folder) ? "person.2.fill" : "sparkles")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Text("Mit Linux im Verbund geht iCloud Drive nicht – dann einen Dienst wählen, den alle Geräte haben, etwa Syncthing (auf dem iPhone z. B. über Möbius Sync).")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(6)
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Name dieses Geräts").font(.headline)
                    TextField("Name", text: $name, prompt: Text("z. B. MacBook Martin"))
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 320)
                    Text("So erscheint der Mac auf den anderen Geräten.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(6)
            }

            HStack(spacing: 12) {
                Button { Task { await create() } } label: {
                    Label("Neuen Verbund anlegen", systemImage: "plus.circle")
                }
                .help("Erstes Gerät: legt den Verbund im gewählten Ordner an.")
                .disabled(!canSubmit || folder.map(hasMarker) == true)
                Button { Task { await join() } } label: {
                    Label("Einem Verbund beitreten", systemImage: "person.badge.plus")
                }
                .help("Im Ordner gibt es schon einen Verbund: Dieser Mac fragt an und wird auf einem anderen Gerät zugelassen.")
                .disabled(!canSubmit)
                if working { ProgressView().controlSize(.small) }
            }
            .controlSize(.large)
        }
    }

    private var trimmedName: String { String(name.trimmingCharacters(in: .whitespaces).prefix(40)) }

    private var canSubmit: Bool { folder != nil && !trimmedName.isEmpty && !working && model.brokerRunning }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Wählen"
        panel.message = "Sync-Ordner wählen – auf allen Geräten derselbe synchronisierte Ordner."
        if let folder {
            panel.directoryURL = FileManager.default.fileExists(atPath: folder.path) ? folder : folder.deletingLastPathComponent()
        }
        if panel.runModal() == .OK, let url = panel.url { folder = url }
    }

    private func create() async {
        guard let folder else { return }
        working = true
        defer { working = false }
        if !FileManager.default.fileExists(atPath: folder.path) {
            // Only the suggested iCloud Drive folder can be missing; NSOpenPanel returns existing ones.
            do {
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
            } catch {
                return model.show("Ordner „\(folder.lastPathComponent)“ ließ sich nicht anlegen.", .failure)
            }
        }
        _ = await model.createSync(folder: folder, name: trimmedName)
    }

    private func join() async {
        guard let folder else { return }
        working = true
        defer { working = false }
        _ = await model.joinSync(folder: folder, name: trimmedName)
    }

    private func folderHint(_ folder: URL) -> String {
        if hasMarker(folder) { return "Hier gibt es schon einen Verbund – „Einem Verbund beitreten“ wählen." }
        if !FileManager.default.fileExists(atPath: folder.path) { return "Der Ordner wird beim Anlegen erstellt." }
        return "Noch kein Verbund in diesem Ordner. Ist der Ordner gerade erst synchronisiert, kurz warten."
    }
}

/// Joined but not yet approved: show this device's code big.
private struct SyncWaitingView: View {
    @EnvironmentObject private var model: AppModel
    let sync: SyncStatus
    @State private var confirmCancel = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Wartet auf Zulassung", systemImage: "hourglass")
                .font(.headline)
                .foregroundStyle(.orange)
            Text("Öffne Finksafe auf einem Gerät, das schon im Verbund ist. Unter „Synchronisation“ erscheint „\(sync.deviceName)“ als Beitrittsanfrage. Vergleiche den Prüfcode dort mit diesem und lass das Gerät zu:")
                .fixedSize(horizontal: false, vertical: true)
            FingerprintText(sync.fingerprint)
            Text("Sobald der Tresorschlüssel im Ordner liegt, übernimmt dieser Mac den Tresor; Einträge, die nur hier liegen, kommen in den Verbund.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            SyncFolderRow(folder: sync.folder)
            SyncStateRow(sync: sync)
            HStack {
                Button("Jetzt prüfen") { Task { await model.syncNow() } }
                Spacer()
                Button("Beitritt abbrechen …", role: .destructive) { confirmCancel = true }
            }
            .disabled(!model.brokerRunning)
        }
        .confirmationDialog("Beitritt abbrechen?", isPresented: $confirmCancel) {
            Button("Beitritt abbrechen", role: .destructive) { Task { await model.leaveSync() } }
        } message: {
            Text("Dieser Mac zieht seine Anfrage zurück. Die Anfrage kann auf den anderen Geräten noch erscheinen – dort ablehnen.")
        }
    }
}

/// Member of the group: folder, own code, last sync, „Jetzt synchronisieren“, „Verbund verlassen …“.
private struct SyncActiveView: View {
    @EnvironmentObject private var model: AppModel
    let sync: SyncStatus
    @State private var working = false
    @State private var confirmLeave = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SyncStateRow(sync: sync)
            GroupBox {
                VStack(alignment: .leading, spacing: 10) {
                    SyncFolderRow(folder: sync.folder)
                    LabeledContent("Dieses Gerät") {
                        Text(sync.deviceName)
                    }
                    LabeledContent("Prüfcode") {
                        Text(sync.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                    }
                    LabeledContent("Geräte") {
                        Text("\(sync.members.filter { !$0.revoked }.count)")
                    }
                }
                .padding(6)
            }
            Text("Neue Geräte treten auf ihrem eigenen Bildschirm bei und erscheinen dann links als Beitrittsanfrage. Abgeglichen wird alle 15 Sekunden und nach jeder Änderung.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button { Task { await syncNow() } } label: {
                    Label("Jetzt synchronisieren", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(working || !model.brokerRunning)
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button("Verbund verlassen …", role: .destructive) { confirmLeave = true }
                    .disabled(!model.brokerRunning)
            }
        }
        .confirmationDialog("Verbund verlassen?", isPresented: $confirmLeave) {
            Button("Verbund verlassen", role: .destructive) { Task { await model.leaveSync() } }
        } message: {
            Text("Dieser Mac synchronisiert danach nicht mehr; die Einträge bleiben hier erhalten, die Dateien im Ordner auch. Auf den anderen Geräten steht er weiter in der Liste – entferne ihn dort, damit er künftige Änderungen nicht mehr lesen kann.")
        }
    }

    private func syncNow() async {
        working = true
        defer { working = false }
        await model.syncNow()
    }
}

private struct SyncFolderRow: View {
    let folder: String

    var body: some View {
        LabeledContent("Ordner") {
            HStack {
                Text(displayPath(URL(fileURLWithPath: folder)))
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Button("Im Finder zeigen") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: folder)])
                }
                .controlSize(.small)
            }
        }
    }
}

private struct SyncStateRow: View {
    let sync: SyncStatus

    var body: some View {
        if let error = sync.lastError {
            Label(syncMessage(error), systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        } else if let last = sync.lastSync {
            Label("Zuletzt synchronisiert \(formatRelative(last))", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        } else {
            Label("Noch nicht synchronisiert", systemImage: "clock")
                .foregroundStyle(.secondary)
        }
    }
}

/// `~/Library/Mobile Documents/com~apple~CloudDocs/Finksafe` when iCloud Drive is on, else nil.
private let iCloudSyncFolder: URL? = {
    let drive = FileManager.default.homeDirectoryForCurrentUser
        .appending(path: "Library/Mobile Documents/com~apple~CloudDocs", directoryHint: .isDirectory)
    guard FileManager.default.fileExists(atPath: drive.path) else { return nil }
    return drive.appending(path: "Finksafe", directoryHint: .isDirectory)
}()

private let computerName: String = (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? "Mac"

/// The folder already holds a sync group (also when iCloud has not downloaded the marker yet).
private func hasMarker(_ folder: URL) -> Bool {
    let manager = FileManager.default
    return manager.fileExists(atPath: folder.appending(path: "finksafe-sync.json").path)
        || manager.fileExists(atPath: folder.appending(path: ".finksafe-sync.json.icloud").path)
}

/// Path with iCloud Drive and the home folder shortened.
private func displayPath(_ url: URL) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let drive = home + "/Library/Mobile Documents/com~apple~CloudDocs"
    let path = url.path
    if path.hasPrefix(drive) { return "iCloud Drive" + path.dropFirst(drive.count) }
    if path.hasPrefix(home) { return "~" + path.dropFirst(home.count) }
    return path
}
