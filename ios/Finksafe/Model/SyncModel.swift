import CryptoKit
import FinksafeSync
import Foundation
import LocalAuthentication
import Observation
import UIKit
import UniformTypeIdentifiers

/// One entry of the synced vault as the list shows it: secret values are never part of it.
struct VaultItem: Identifiable, Equatable {
    struct Field: Identifiable, Equatable {
        let key: String
        let label: String
        /// Copy only (Face ID each time); `value` is nil.
        let secret: Bool
        let value: String?
        var id: String { key }
    }

    /// The entry's uid (record key).
    let id: String
    let slug: String
    let name: String
    let plugin: String
    let pluginName: String
    let fields: [Field]

    func matches(_ search: String) -> Bool {
        guard !search.isEmpty else { return true }
        return [name, slug, pluginName, plugin].contains { $0.localizedStandardContains(search) }
            || fields.contains { $0.value?.localizedStandardContains(search) ?? false }
    }
}

/// Why the vault cannot be shown; each case has a German text and a way out in the UI.
enum SyncProblem: Error, Equatable {
    case folderMissing
    case notInitialized
    case requestGone
    case removed
    case unreadable

    var title: String {
        switch self {
        case .folderMissing: "Sync-Ordner nicht erreichbar"
        case .notInitialized: "Kein Verbund in diesem Ordner"
        case .requestGone: "Beitrittsanfrage nicht mehr da"
        case .removed: "Aus dem Verbund entfernt"
        case .unreadable: "Tresor nicht lesbar"
        }
    }

    var text: String {
        switch self {
        case .folderMissing:
            "Der gewählte Ordner ist nicht mehr da oder Finksafe darf ihn nicht mehr lesen. Wähle ihn neu aus."
        case .notInitialized:
            "In diesem Ordner hat noch kein Gerät einen Verbund angelegt. Lege ihn am Mac unter „Synchronisation“ an und wähle dann denselben Ordner."
        case .requestGone:
            "Die Anfrage dieses iPhones liegt nicht mehr im Sync-Ordner – vermutlich wurde sie am Mac abgelehnt. Frage neu an, um beizutreten."
        case .removed:
            "Dieses iPhone wurde an einem anderen Gerät aus dem Verbund entfernt. Tritt neu bei, um den Tresor wieder zu sehen."
        case .unreadable:
            "Die Gerätedateien sind mit einem Schlüssel verschlüsselt, den dieses iPhone nicht hat. Wurde das iPhone am Mac entfernt, tritt neu bei."
        }
    }
}

/// The iPhone as a read-only member of the synced vault (ADR 0003, 0004). Never writes a device document.
@MainActor
@Observable
final class SyncModel {
    static let shared = SyncModel()

    enum Phase { case setup, waiting, joined }

    /// Non-secret membership data (UserDefaults). Keys live in the keychain (`SyncKeys`).
    struct Config: Codable {
        var deviceID: String
        var name: String
        var fingerprint: String
        var bookmark: Data?
        /// Vault keys this iPhone holds; empty while waiting for approval.
        var keyIDs: [String]
    }

    private(set) var config: Config?
    private(set) var problem: SyncProblem?
    /// Folder chosen in the setup, before joining.
    private(set) var chosenFolder: URL?
    /// nil while locked.
    private(set) var items: [VaultItem]?
    /// Device files that could not be decrypted at the last read.
    private(set) var unreadable = 0
    private(set) var lastRead: Date?
    /// Waiting for approval: an envelope for this iPhone is there.
    private(set) var approved = false
    private(set) var busy: Set<String> = []

    @ObservationIgnored private var folder: URL?
    @ObservationIgnored private var autoAccepted = false
    @ObservationIgnored private var autoUnlocked = false
    #if DEBUG
    @ObservationIgnored private var debugCopy = UserDefaults.standard.string(forKey: "syncCopy")
    #endif

    private static let configKey = "syncConfig"
    private static let platform = "ios"

    var phase: Phase {
        guard let config else { return .setup }
        return config.keyIDs.isEmpty ? .waiting : .joined
    }

    /// Without a pairing but with a membership the vault is what this iPhone is for.
    var startsInVault: Bool {
        #if DEBUG
        if UserDefaults.standard.string(forKey: "syncFolder") != nil { return true }
        #endif
        return phase != .setup
    }

    var folderName: String? { (folder ?? chosenFolder)?.lastPathComponent }

    func isBusy(_ key: String) -> Bool { busy.contains(key) }

    private init() {
        #if DEBUG
        if UserDefaults.standard.bool(forKey: "syncReset") {
            UserDefaults.standard.removeObject(forKey: Self.configKey)
            SyncKeys.deleteAll()
        }
        #endif
        if let data = UserDefaults.standard.data(forKey: Self.configKey),
           let config = try? JSONDecoder().decode(Config.self, from: data) {
            if SyncKeys.memberKeyExists {
                self.config = config
                folder = resolveFolder(config)
                if folder == nil { problem = .folderMissing }
            } else {
                // Restored from a backup onto another iPhone: the keys stay on the old one.
                UserDefaults.standard.removeObject(forKey: Self.configKey)
            }
        }
        #if DEBUG
        // `-syncFolder <path>` skips the picker (simulator); without a membership it joins right away.
        if let path = UserDefaults.standard.string(forKey: "syncFolder") {
            if config == nil {
                chosenFolder = URL(fileURLWithPath: path, isDirectory: true)
                let name = UserDefaults.standard.string(forKey: "syncName") ?? "iPhone"
                Task { await join(name: name) }
            } else {
                folder = URL(fileURLWithPath: path, isDirectory: true)
                problem = nil
            }
        }
        #endif
    }

    // MARK: setup

    /// From the document picker: keeps security-scoped access for the rest of the session.
    func choose(_ url: URL) {
        chosenFolder?.stopAccessingSecurityScopedResource()
        _ = url.startAccessingSecurityScopedResource()
        chosenFolder = url
        problem = nil
    }

    func join(name rawName: String) async {
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let folder = chosenFolder else { return }
        guard (1...40).contains(name.count) else {
            report(title: "Name ungültig", text: "Der Name muss 1 bis 40 Zeichen lang sein.")
            return
        }
        guard begin("join") else { return }
        defer { end("join") }
        do {
            guard await Self.io({ SyncFolder.isInitialized(folder) }) else { throw SyncProblem.notInitialized }
            let publicKey = try SyncKeys.createMemberKey()
            let deviceID = SyncFolder.newDeviceID()
            let member = SyncMember(id: deviceID, name: name, platform: Self.platform,
                                    publicKey: publicKey.base64EncodedString(), created: .now)
            try await Self.tryIO { try SyncFolder.writeMember(member, to: folder) }
            var config = Config(deviceID: deviceID, name: name, fingerprint: SyncFolder.fingerprint(publicKeyRaw: publicKey),
                                bookmark: nil, keyIDs: [])
            #if DEBUG
            if UserDefaults.standard.string(forKey: "syncFolder") == nil { config.bookmark = try folder.bookmarkData() }
            #else
            config.bookmark = try folder.bookmarkData()
            #endif
            save(config)
            self.folder = folder
            chosenFolder = nil
            problem = nil
            approved = false
            autoAccepted = false
        } catch let problem as SyncProblem {
            self.problem = problem
        } catch {
            SyncKeys.deleteAll()
            report(error, title: "Beitreten fehlgeschlagen")
        }
    }

    /// Asks again after a rejection or removal: new key, new member file in the same folder.
    func rejoin() {
        let folder = self.folder
        let name = config?.name
        leave()
        guard let folder else { return }
        _ = folder.startAccessingSecurityScopedResource()
        chosenFolder = folder
        Task { await join(name: name ?? "iPhone") }
    }

    /// Forgets the membership on this iPhone. A pending request is withdrawn; a joined iPhone stays listed at the Mac
    /// until it is removed there (that rotates the vault key).
    func leave() {
        if let config, let folder, config.keyIDs.isEmpty {
            try? FileManager.default.removeItem(at: folder.appendingPathComponent("members/\(config.deviceID).json"))
        }
        SyncKeys.deleteAll()
        UserDefaults.standard.removeObject(forKey: Self.configKey)
        folder?.stopAccessingSecurityScopedResource()
        folder = nil
        config = nil
        items = nil
        problem = nil
        approved = false
        unreadable = 0
        lastRead = nil
    }

    /// The folder after `folderMissing`: replaces the bookmark, keeps the membership.
    func relocate(_ url: URL) {
        guard var config else { return }
        folder?.stopAccessingSecurityScopedResource()
        _ = url.startAccessingSecurityScopedResource()
        config.bookmark = try? url.bookmarkData()
        save(config)
        folder = url
        problem = nil
    }

    // MARK: polling (no Face ID)

    /// While waiting: is the request still there, is there an envelope? While joined: is the folder still there?
    func poll() async {
        guard let config, let folder else { return }
        let result = await Self.io { () -> (exists: Bool, member: Bool, envelopes: [String]) in
            guard FileManager.default.fileExists(atPath: folder.path) else { return (false, false, []) }
            Self.download(folder.appendingPathComponent("members"))
            let member = SyncFolder.members(folder).contains { $0.id == config.deviceID }
            return (true, member, Self.envelopeKeyIDs(folder, deviceID: config.deviceID))
        }
        guard self.config?.deviceID == config.deviceID else { return }
        if !result.exists {
            problem = .folderMissing
            return
        }
        if problem == .folderMissing { problem = nil }
        guard phase == .waiting else { return }
        approved = !result.envelopes.isEmpty
        if approved {
            if problem == .requestGone { problem = nil }
            if !autoAccepted, UIApplication.shared.applicationState == .active {
                autoAccepted = true
                await acceptKey()
            }
        } else if !result.member {
            problem = .requestGone
        }
    }

    // MARK: Face ID

    /// Opens the envelope(s) for this iPhone and shows the vault.
    func acceptKey() async {
        guard phase == .waiting, begin("accept") else { return }
        defer { end("accept") }
        do {
            let context = try await SyncKeys.authenticate(reason: "Tresorschlüssel übernehmen")
            try await read(context: context, copy: nil)
            approved = false
            AppModel.shared.showToast("Dem Verbund beigetreten")
        } catch {
            handle(error, title: "Beitreten fehlgeschlagen")
        }
    }

    func unlock() async {
        guard phase == .joined, begin("unlock") else { return }
        defer { end("unlock") }
        do {
            let context = try await SyncKeys.authenticate(reason: "Tresor öffnen")
            try await read(context: context, copy: nil)
        } catch {
            handle(error, title: "Öffnen fehlgeschlagen")
        }
    }

    /// Once per foreground session, when the vault tab shows.
    func unlockAutomatically() async {
        guard phase == .joined, items == nil, problem == nil, !autoUnlocked else { return }
        autoUnlocked = true
        await unlock()
    }

    func lock() {
        items = nil
        autoUnlocked = false
    }

    /// Face ID → read the device files → value → local pasteboard for 60 s. The value is never shown.
    func copy(_ item: VaultItem, field: VaultItem.Field) async {
        let key = "copy:\(item.id)/\(field.key)"
        guard begin(key) else { return }
        defer { end(key) }
        do {
            let context = try await SyncKeys.authenticate(reason: "„\(field.label)“ von „\(item.name)“ kopieren")
            guard let value = try await read(context: context, copy: (item.id, field.key)) else {
                report(title: "Kopieren fehlgeschlagen", text: "Den Wert gibt es im Tresor nicht mehr.")
                return
            }
            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: value]],
                                          options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(60)])
            AppModel.shared.showToast("„\(field.label)“ kopiert – für 60 s")
        } catch {
            handle(error, title: "Kopieren fehlgeschlagen")
        }
    }

    // MARK: reading

    /// Opens new envelopes, reads and merges all device files, refreshes `items`. With `copy` it returns that value.
    @discardableResult
    private func read(context: LAContext, copy: (uid: String, field: String)?) async throws -> String? {
        guard var config else { throw SyncKeyError.missing }
        guard let folder else { throw SyncProblem.folderMissing }
        let stored = try SyncKeys.vaultKeys(context: context)
        let known = Set(stored.keys)
        let memberKey = try SyncKeys.memberKey(context: context)
        let deviceID = config.deviceID
        let result = try await Self.tryIO { () throws -> ReadResult in
            var keys = stored
            guard FileManager.default.fileExists(atPath: folder.path) else { throw SyncProblem.folderMissing }
            for keyID in Self.envelopeKeyIDs(folder, deviceID: deviceID) where !known.contains(keyID) {
                guard let data = SyncFolder.envelope(for: deviceID, keyID: keyID, in: folder) else { continue }
                // After joining, a new key counts only when a holder of a known key wrote it (rotation); otherwise
                // anyone with write access to the folder could slip in a key and entries of their own.
                if !stored.isEmpty, SyncFolder.vouchingKeyID(data, keys: stored) == nil { continue }
                let opened = try SyncFolder.openEnvelope(data, with: memberKey, deviceID: deviceID)
                keys[opened.keyID] = opened.vaultKey
            }
            return Self.readVault(folder, deviceID: deviceID, keys: keys, copy: copy)
        }
        if Set(result.keys.keys) != known {
            try SyncKeys.storeVaultKeys(result.keys)
            config.keyIDs = result.keys.keys.sorted()
            save(config)
        }
        if result.revoked { throw SyncProblem.removed }
        if result.readable == 0 && result.unreadable > 0 { throw SyncProblem.unreadable }
        problem = nil
        items = result.items
        unreadable = result.unreadable
        lastRead = .now
        #if DEBUG
        if let target = debugCopy {
            debugCopy = nil
            let parts = target.split(separator: "/", maxSplits: 1).map(String.init)
            if parts.count == 2, let item = result.items.first(where: { $0.slug == parts[0] }),
               let field = item.fields.first(where: { $0.key == parts[1] }) {
                Task { await self.copy(item, field: field) }
            }
        }
        #endif
        return result.value
    }

    private struct ReadResult: @unchecked Sendable {
        var keys: [String: SymmetricKey]
        var items: [VaultItem] = []
        var readable = 0
        var unreadable = 0
        var revoked = false
        var value: String?
    }

    nonisolated private static func readVault(_ folder: URL, deviceID: String, keys: [String: SymmetricKey],
                                              copy: (uid: String, field: String)?) -> ReadResult {
        download(folder.appendingPathComponent("devices"))
        let (all, unreadable) = SyncFolder.readDocuments(folder, keys: keys)
        // A removed device may still hold an old key: its later writes do not count.
        let revoked = Set(all.flatMap(\.revoked))
        let documents = all.filter { !revoked.contains($0.device.id) }
        var result = ReadResult(keys: keys, readable: documents.count, unreadable: unreadable.count)
        result.revoked = revoked.contains(deviceID)
        let catalog = PluginCatalog.shared
        for record in SyncMerge.winners(documents.map(\.records)).values where record.kind == "entry" && !record.deleted {
            guard case .object(let object)? = record.data, case .string(let name)? = object["name"],
                  case .string(let plugin)? = object["plugin"] else { continue }
            var values: [String: String] = [:]
            if case .object(let raw)? = object["values"] {
                for (key, value) in raw { if case .string(let text) = value { values[key] = text } }
            }
            var slug = record.key
            if case .string(let id)? = object["id"] { slug = id }
            let definition = catalog.plugins[plugin]
            // Plugin order first, then values the plugin does not know (unknown plugin: all secret).
            var fields: [VaultItem.Field] = []
            var totp: Set<String> = []
            for field in definition?.fields ?? [] {
                guard let value = values[field.key] else { continue }
                if field.type == "totp" { totp.insert(field.key) }
                fields.append(.init(key: field.key, label: field.label, secret: field.isSecret, value: field.isSecret ? nil : value))
            }
            let rest = values.keys.filter { key in !fields.contains { $0.key == key } }.sorted()
            for key in rest {
                if values[key]?.lowercased().hasPrefix("otpauth://") == true { totp.insert(key) }
                fields.append(.init(key: key, label: key, secret: true, value: nil))
            }
            result.items.append(VaultItem(id: record.key, slug: slug, name: name, plugin: plugin,
                                          pluginName: definition?.name ?? plugin, fields: fields))
            if let copy, copy.uid == record.key, let value = values[copy.field] {
                result.value = totp.contains(copy.field) ? TOTPCode.now(value) : value
            }
        }
        result.items.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        return result
    }

    /// keyIDs with an envelope for this device (`keys/<keyID>/<deviceID>.key`).
    nonisolated private static func envelopeKeyIDs(_ folder: URL, deviceID: String) -> [String] {
        let keys = folder.appendingPathComponent("keys")
        for keyID in (try? FileManager.default.contentsOfDirectory(atPath: keys.path)) ?? [] {
            download(keys.appendingPathComponent(keyID))
        }
        return SyncFolder.envelopeKeyIDs(for: deviceID, in: folder)
    }

    /// iCloud Drive keeps files not yet downloaded as `.<name>.icloud`: asks for them and waits a little.
    nonisolated private static func download(_ directory: URL) {
        let manager = FileManager.default
        guard let names = try? manager.contentsOfDirectory(atPath: directory.path) else { return }
        let pending = names.compactMap { name -> URL? in
            guard name.hasPrefix("."), name.hasSuffix(".icloud") else { return nil }
            let file = directory.appendingPathComponent(String(name.dropFirst().dropLast(".icloud".count)))
            try? manager.startDownloadingUbiquitousItem(at: file)
            return file
        }
        var attempts = 0
        while attempts < 20, pending.contains(where: { !manager.fileExists(atPath: $0.path) }) {
            Thread.sleep(forTimeInterval: 0.25)
            attempts += 1
        }
    }

    // MARK: helpers

    /// File IO off the main actor.
    nonisolated private static func tryIO<T>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }

    nonisolated private static func io<T>(_ work: @escaping @Sendable () -> T) async -> T {
        await Task.detached(priority: .userInitiated) { work() }.value
    }

    private func resolveFolder(_ config: Config) -> URL? {
        guard let bookmark = config.bookmark else { return nil }
        var stale = false
        guard let url = try? URL(resolvingBookmarkData: bookmark, bookmarkDataIsStale: &stale) else { return nil }
        _ = url.startAccessingSecurityScopedResource()
        if stale, let fresh = try? url.bookmarkData() {
            var config = config
            config.bookmark = fresh
            save(config)
        }
        return url
    }

    private func save(_ config: Config) {
        self.config = config
        if let data = try? JSONEncoder().encode(config) { UserDefaults.standard.set(data, forKey: Self.configKey) }
    }

    private func begin(_ key: String) -> Bool { busy.insert(key).inserted }

    private func end(_ key: String) { busy.remove(key) }

    private func handle(_ error: Error, title: String) {
        if let problem = error as? SyncProblem {
            self.problem = problem
            items = nil
        } else {
            report(error, title: title)
        }
    }

    private func report(title: String, text: String) {
        AppModel.shared.message = AppModel.Message(title: title, text: text)
    }

    private func report(_ error: Error, title: String) {
        let text: String? = switch error {
        case let error as SyncKeyError:
            switch error {
            case .missing: "Die Schlüssel dieses iPhones fehlen. Verlasse den Verbund und tritt neu bei."
            case .noBiometry: "Face ID ist nicht eingerichtet. Richte Face ID in den Einstellungen ein, bevor du beitrittst."
            case .keychain(let status): "Der Schlüsselbund meldet Fehler \(status). Ist Face ID seit dem Beitritt geändert worden, tritt neu bei."
            case .creation: "Der Schlüssel dieses iPhones konnte nicht erzeugt werden."
            }
        case is LAError, is CancellationError: AppModel.describe(error)
        case is CocoaError: "Der Sync-Ordner ließ sich nicht lesen oder beschreiben."
        default: "Der Tresorschlüssel ließ sich nicht öffnen. Ist Face ID seit dem Beitritt geändert worden, tritt neu bei."
        }
        if let text { report(title: title, text: text) }
    }
}
