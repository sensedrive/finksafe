// Every `import FinksafeCore` also sees the sync formats, JSON and Base64URL.
@_exported import FinksafeSync
import Crypto
import Foundation

public struct SyncError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { code }
}

/// Sync membership of this device and the merged records; stored in the vault (secret: member key, vault keys).
public struct SyncState: Codable, Sendable, Equatable {
    public var folder: String
    public var deviceID: String
    public var deviceName: String
    public var platform: String
    /// base64 raw software P-256 agreement private key.
    public var memberKey: String
    /// keyID → base64 vault key.
    public var vaultKeys: [String: String]
    /// nil while waiting for approval.
    public var currentKeyID: String?
    /// Highest rev seen.
    public var clock: UInt64
    /// Merged winners incl. tombstones, by "kind/key".
    public var records: [String: SyncRecord]
    public var revoked: [String]
    public var lastSync: Date?
    public var lastError: String?
    /// Whether devices/apns/ntfy were merged into the Fernfreigabe settings already. Until then a newly set up
    /// Fernfreigabe takes the synced records instead of deleting them.
    public var remoteSynced: Bool

    init(folder: String, deviceID: String, deviceName: String, platform: String, memberKey: String,
         vaultKeys: [String: String], currentKeyID: String?) {
        self.folder = folder
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.platform = platform
        self.memberKey = memberKey
        self.vaultKeys = vaultKeys
        self.currentKeyID = currentKeyID
        clock = 0
        records = [:]
        revoked = []
        remoteSynced = false
    }

    private enum CodingKeys: String, CodingKey {
        case folder, deviceID, deviceName, platform, memberKey, vaultKeys, currentKeyID, clock, records, revoked,
             lastSync, lastError, remoteSynced
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        folder = try container.decode(String.self, forKey: .folder)
        deviceID = try container.decode(String.self, forKey: .deviceID)
        deviceName = try container.decode(String.self, forKey: .deviceName)
        platform = try container.decode(String.self, forKey: .platform)
        memberKey = try container.decode(String.self, forKey: .memberKey)
        vaultKeys = try container.decode([String: String].self, forKey: .vaultKeys)
        currentKeyID = try container.decodeIfPresent(String.self, forKey: .currentKeyID)
        clock = try container.decode(UInt64.self, forKey: .clock)
        records = try container.decode([String: SyncRecord].self, forKey: .records)
        revoked = try container.decode([String].self, forKey: .revoked)
        lastSync = try container.decodeIfPresent(Date.self, forKey: .lastSync)
        lastError = try container.decodeIfPresent(String.self, forKey: .lastError)
        remoteSynced = try container.decodeIfPresent(Bool.self, forKey: .remoteSynced) ?? false
    }
}

public struct SyncReport: Sendable, Equatable {
    /// Records changed by other devices in this run.
    public let applied: Int
    /// Own device document rewritten.
    public let written: Bool
    /// This device holds a vault key (false while waiting for approval).
    public let joined: Bool
    /// Labels (entry name …) of local changes that lost a conflict.
    public let overwritten: [String]
    /// Device files that could not be decrypted (tampered, or sealed with a key this device does not have).
    public let unreadable: [String]
    /// Not-Aus state of another device taken over in this run (ADR 0009).
    public var emergency: EmergencyChange? = nil
}

public struct SyncStatus: Sendable, Equatable {
    public struct Member: Sendable, Equatable {
        public let id: String
        public let name: String
        public let platform: String
        public let fingerprint: String
        public let isSelf: Bool
        public let revoked: Bool
        /// When its device document was written.
        public let lastSeen: Date?
        /// Approval page (Fernfreigabe) of that device, as its document says.
        public var origin: String? = nil
    }

    public let configured: Bool
    public let folder: String?
    public let deviceID: String?
    public let deviceName: String?
    public let joined: Bool
    /// Own fingerprint.
    public let fingerprint: String?
    public let members: [Member]
    /// Join requests: no envelope for the current key, not revoked.
    public let pending: [Member]
    public let lastSync: Date?
    public let lastError: String?

    static let notConfigured = SyncStatus(configured: false, folder: nil, deviceID: nil, deviceName: nil, joined: false,
                                          fingerprint: nil, members: [], pending: [], lastSync: nil, lastError: nil)
}

/// Vault sync over a shared folder (ADR 0003). Never holds the vault lock during file IO; thread-safe.
public final class SyncEngine: @unchecked Sendable {
    private let vault: Vault
    private let mutex = NSLock()
    /// Per process: device → written of its last read document.
    private var lastSeen: [String: Date]?
    /// Per process: device → origin from its last read document.
    private var origins: [String: String] = [:]
    private var lastSync: Date?
    private var lastError: String?
    private var attempted = false
    private var origin: String??

    public init(vault: Vault) { self.vault = vault }

    // MARK: membership

    /// First device: initializes the folder, creates the vault key and writes the first document.
    public func create(folder: URL, deviceName: String, platform: String, origin: String?) throws {
        try locked {
            let snapshot = try readableSnapshot()
            guard snapshot.sync == nil else { throw SyncError("already_configured") }
            try Self.validate(name: deviceName, platform: platform)
            try Self.checkExists(folder)
            if SyncFolder.isInitialized(folder), !SyncFolder.members(folder).isEmpty { throw SyncError("folder_in_use") }
            try SyncFolder.initialize(folder)
            let key = SoftwareAgreementKey()
            let id = SyncFolder.newDeviceID()
            let member = SyncMember(id: id, name: deviceName, platform: platform,
                                    publicKey: key.publicKeyRaw.base64EncodedString(), created: Date())
            try SyncFolder.writeMember(member, to: folder)
            let vaultKey = SyncFolder.newVaultKey()
            let keyID = SyncFolder.keyID(vaultKey)
            try SyncFolder.writeEnvelope(vaultKey: vaultKey, keyID: keyID, to: member, from: id, folder: folder)
            let state = SyncState(folder: folder.path, deviceID: id, deviceName: deviceName, platform: platform,
                                  memberKey: key.rawRepresentation.base64EncodedString(),
                                  vaultKeys: [keyID: Self.encode(vaultKey)], currentKeyID: keyID)
            try vault.mutate { $0.sync = state }
            resetSession()
            _ = try run(origin: origin)
        }
    }

    /// Writes this device's member file; returns its fingerprint to compare on the approving device.
    public func requestJoin(folder: URL, deviceName: String, platform: String) throws -> String {
        try locked {
            let snapshot = try readableSnapshot()
            guard snapshot.sync == nil else { throw SyncError("already_configured") }
            try Self.validate(name: deviceName, platform: platform)
            try Self.checkExists(folder)
            guard SyncFolder.isInitialized(folder) else { throw SyncError("folder_not_initialized") }
            let key = SoftwareAgreementKey()
            let id = SyncFolder.newDeviceID()
            try SyncFolder.writeMember(SyncMember(id: id, name: deviceName, platform: platform,
                                                  publicKey: key.publicKeyRaw.base64EncodedString(), created: Date()), to: folder)
            let state = SyncState(folder: folder.path, deviceID: id, deviceName: deviceName, platform: platform,
                                  memberKey: key.rawRepresentation.base64EncodedString(), vaultKeys: [:], currentKeyID: nil)
            try vault.mutate { $0.sync = state }
            resetSession()
            return SyncFolder.fingerprint(publicKeyRaw: key.publicKeyRaw)
        }
    }

    /// Members without an envelope for the current key that are not revoked; empty while not joined.
    public func pendingMembers() -> [(member: SyncMember, fingerprint: String)] {
        mutex.withLock {
            guard let state = vault.snapshot().sync, state.currentKeyID != nil else { return [] }
            return Self.pending(state).map { ($0, SyncFolder.fingerprint(publicKeyRaw: $0.publicKeyRaw ?? Data())) }
        }
    }

    /// Writes the current vault key for a member (after the user compared its fingerprint).
    public func approve(memberID: String) throws {
        try locked {
            let state = try configuredState()
            guard let keyID = state.currentKeyID, let key = Self.vaultKeys(state)[keyID] else { throw SyncError("not_a_member") }
            let folder = URL(fileURLWithPath: state.folder)
            try Self.checkFolder(folder)
            guard memberID != state.deviceID, !state.revoked.contains(memberID),
                  let member = SyncFolder.members(folder).first(where: { $0.id == memberID }) else { throw SyncError("unknown_member") }
            try SyncFolder.writeEnvelope(vaultKey: key, keyID: keyID, to: member, from: state.deviceID, folder: folder)
        }
    }

    /// Revokes a member (or rejects a join request). A member that had a vault key triggers a new vault key with
    /// envelopes for the others; then the own document is rewritten.
    public func remove(memberID: String) throws {
        try locked {
            var state = try configuredState()
            guard let currentKeyID = state.currentKeyID else { throw SyncError("not_a_member") }
            let folder = URL(fileURLWithPath: state.folder)
            try Self.checkFolder(folder)
            guard memberID != state.deviceID, SyncFolder.members(folder).contains(where: { $0.id == memberID }) else {
                throw SyncError("unknown_member")
            }
            var keys = Self.vaultKeys(state)
            if !state.revoked.contains(memberID) { state.revoked.append(memberID) }
            let holders = keys.keys.reduce(into: Set<String>()) { $0.formUnion(SyncFolder.envelopeHolders(keyID: $1, in: folder)) }
            if holders.contains(memberID) {
                let next = try Self.rotate(state: state, keys: keys, from: currentKeyID, revoked: Set(state.revoked), folder: folder)
                keys[next.keyID] = next.key
                state.vaultKeys = keys.mapValues(Self.encode)
                state.currentKeyID = next.keyID
            }
            let updated = state
            try mapped { try vault.mutate { $0.sync = updated } }
            let knownOrigin = origin ?? SyncFolder.readDocument(state.deviceID, in: folder, keys: keys)?.device.origin
            _ = try run(origin: knownOrigin)
        }
    }

    /// Drops the sync state locally; the files in the folder stay.
    public func leave() throws {
        try locked {
            _ = try configuredState()
            try mapped { try vault.mutate { $0.sync = nil } }
            resetSession()
        }
    }

    // MARK: sync

    /// Pending: looks for an envelope. Joined: reads all documents, merges, applies winners, records local changes and
    /// rewrites the own document when its content changed.
    public func sync(origin: String?) throws -> SyncReport {
        try locked { try run(origin: origin) }
    }

    public func status() -> SyncStatus {
        mutex.withLock {
            guard let state = vault.snapshot().sync else { return .notConfigured }
            let folder = URL(fileURLWithPath: state.folder)
            let keys = Self.vaultKeys(state)
            if lastSeen == nil, !keys.isEmpty {
                let documents = SyncFolder.readDocuments(folder, keys: keys).documents
                lastSeen = Dictionary(documents.map { ($0.device.id, $0.written) }, uniquingKeysWith: { $1 })
                origins = Dictionary(documents.compactMap { doc in doc.device.origin.map { (doc.device.id, $0) } }, uniquingKeysWith: { $1 })
            }
            let ownKey = Data(base64Encoded: state.memberKey).flatMap { try? SoftwareAgreementKey(rawRepresentation: $0) }
            let pendingIDs = state.currentKeyID == nil ? [] : Set(Self.pending(state).map(\.id))
            var members: [SyncStatus.Member] = []
            var pending: [SyncStatus.Member] = []
            var files = SyncFolder.members(folder)
            if !files.contains(where: { $0.id == state.deviceID }), let ownKey {
                files.insert(SyncMember(id: state.deviceID, name: state.deviceName, platform: state.platform,
                                        publicKey: ownKey.publicKeyRaw.base64EncodedString(), created: Date()), at: 0)
            }
            for member in files {
                let entry = SyncStatus.Member(
                    id: member.id, name: member.name, platform: member.platform,
                    fingerprint: SyncFolder.fingerprint(publicKeyRaw: member.publicKeyRaw ?? Data()),
                    isSelf: member.id == state.deviceID, revoked: state.revoked.contains(member.id),
                    lastSeen: lastSeen?[member.id], origin: origins[member.id]
                )
                if pendingIDs.contains(member.id) { pending.append(entry) } else { members.append(entry) }
            }
            return SyncStatus(
                configured: true, folder: state.folder, deviceID: state.deviceID, deviceName: state.deviceName,
                joined: state.currentKeyID != nil, fingerprint: ownKey.map { SyncFolder.fingerprint(publicKeyRaw: $0.publicKeyRaw) },
                members: members, pending: pending,
                lastSync: lastSync ?? state.lastSync, lastError: attempted ? lastError : state.lastError
            )
        }
    }

    // MARK: run

    private func run(origin: String?) throws -> SyncReport {
        do {
            let report = try runOnce(origin: origin)
            self.origin = .some(origin)
            attempted = true
            lastError = nil
            lastSync = Date()
            return report
        } catch {
            let failure = (error as? SyncError) ?? SyncError("io_failed")
            attempted = true
            lastError = failure.code
            throw failure
        }
    }

    private func runOnce(origin: String?) throws -> SyncReport {
        let snapshot = try readableSnapshot()
        guard var state = snapshot.sync else { throw SyncError("not_configured") }
        let folder = URL(fileURLWithPath: state.folder)
        try Self.checkFolder(folder)
        guard let memberKey = Data(base64Encoded: state.memberKey).flatMap({ try? SoftwareAgreementKey(rawRepresentation: $0) }) else {
            throw SyncError("vault_unreadable")
        }
        let me = state.deviceID

        // Envelopes: new keys must be vouched by a key held already (except the first one while joining).
        var keys = Self.vaultKeys(state)
        let envelopes = Dictionary(uniqueKeysWithValues: SyncFolder.envelopeKeyIDs(for: me, in: folder).compactMap { keyID in
            SyncFolder.envelope(for: me, keyID: keyID, in: folder).map { (keyID, $0) }
        })
        var acceptUnvouched = keys.isEmpty
        var progress = true
        while progress {
            progress = false
            for (keyID, data) in envelopes.sorted(by: { $0.key < $1.key }) where keys[keyID] == nil {
                guard acceptUnvouched || SyncFolder.vouchingKeyID(data, keys: keys) != nil,
                      let opened = try? SyncFolder.openEnvelope(data, with: memberKey, deviceID: me),
                      opened.keyID == keyID else { continue }
                keys[keyID] = opened.vaultKey
                progress = true
            }
            acceptUnvouched = false
        }
        guard !keys.isEmpty else {
            return SyncReport(applied: 0, written: false, joined: false, overwritten: [], unreadable: [])
        }
        var superseded = Set<String>()
        for (keyID, data) in envelopes where keys[keyID] != nil {
            if let vouching = SyncFolder.vouchingKeyID(data, keys: keys) { superseded.insert(vouching) }
        }

        // Documents and revocations; documents sealed with fresh keys count first.
        let (documents, unreadable) = SyncFolder.readDocuments(folder, keys: keys)
        lastSeen = Dictionary(documents.map { ($0.device.id, $0.written) }, uniquingKeysWith: { $1 })
        origins = Dictionary(documents.compactMap { doc in doc.device.origin.map { (doc.device.id, $0) } }, uniquingKeysWith: { $1 })
        let ordered = documents.filter { $0.device.id != me }.sorted {
            (superseded.contains($0.keyID) ? 1 : 0, $0.device.id) < (superseded.contains($1.keyID) ? 1 : 0, $1.device.id)
        }
        var revoked = Set(state.revoked)
        var grew = true
        while grew {
            grew = false
            for document in ordered where !revoked.contains(document.device.id) {
                let added = Set(document.revoked).subtracting(revoked)
                if !added.isEmpty {
                    revoked.formUnion(added)
                    grew = true
                }
            }
        }
        let others = ordered.filter { !revoked.contains($0.device.id) }

        // Current key: newest one not compromised (held by a revoked member); none left → rotate.
        let candidates = keys.keys.filter { keyID in
            !superseded.contains(keyID) && SyncFolder.envelopeHolders(keyID: keyID, in: folder).isDisjoint(with: revoked)
        }
        var current = state.currentKeyID ?? keys.keys.max()!
        if let best = candidates.max() {
            current = best
        } else if !revoked.contains(me) {
            let next = try Self.rotate(state: state, keys: keys, from: current, revoked: revoked, folder: folder)
            keys[next.keyID] = next.key
            current = next.keyID
        }
        state.vaultKeys = keys.mapValues(Self.encode)
        state.currentKeyID = current
        state.revoked = revoked.sorted()

        // Merge and apply; recomputed inside the vault lock so concurrent vault changes are not lost.
        let remote = others.map(\.records)
        var result = Self.reconcile(snapshot, state: state, remote: remote)
        if result.data != snapshot {
            result = try mapped {
                try vault.mutate { data -> Reconciled in
                    var reconciled = Self.reconcile(data, state: state, remote: remote)
                    reconciled.data.sync?.lastSync = Date()
                    reconciled.data.sync?.lastError = nil
                    data = reconciled.data
                    return reconciled
                }
            }
        }
        let merged = result.data.sync ?? state

        // Own document only when its content changed.
        let document = DeviceDocument(
            device: .init(id: me, name: merged.deviceName, platform: merged.platform, origin: origin),
            keyID: current, written: Date(), clock: merged.clock,
            records: merged.records.values.sorted { $0.id < $1.id }, revoked: merged.revoked
        )
        let existing = SyncFolder.readDocument(me, in: folder, keys: [current: keys[current]!])
        let write = existing.map { $0.device != document.device || $0.records != document.records || $0.revoked != document.revoked } ?? true
        if write {
            try mapped { try SyncFolder.writeDocument(document, key: keys[current]!, folder: folder) }
            lastSeen?[me] = document.written
        }
        origins[me] = origin
        return SyncReport(applied: result.applied, written: write, joined: true, overwritten: result.overwritten,
                          unreadable: unreadable, emergency: result.emergency)
    }

    // MARK: merge (pure)

    struct Reconciled {
        var data: VaultData
        var applied: Int
        var overwritten: [String]
        var emergency: EmergencyChange?
    }

    private struct Item {
        let kind: String
        let key: String
        let data: JSON
        let label: String
        var id: String { kind + "/" + key }
    }

    private static let remoteKinds: Set<String> = ["remote_device", "apns", "ntfy"]

    /// Local changes → records, merge with the other documents, apply winners, slug renames → records.
    static func reconcile(_ input: VaultData, state: SyncState, remote: [[SyncRecord]]) -> Reconciled {
        var data = input
        var state = state
        let me = state.deviceID
        let withRemote = data.remote != nil
        let remoteFirst = withRemote && !state.remoteSynced
        var records = state.records
        var clock = max(state.clock, records.values.map(\.rev).max() ?? 0)
        let local = project(data)
        // First merge into a Fernfreigabe: synced devices/apns/ntfy win over the local ones; only new ones are changes.
        let known = remoteFirst ? Set(records.keys).union(remote.joined().map(\.id)) : []

        // Local changes since the last run.
        var changed: [String] = []
        for (id, item) in local {
            if let record = records[id], !record.deleted,
               SyncMerge.canonical(record.data) == SyncMerge.canonical(item.data) { continue }
            if remoteFirst && remoteKinds.contains(item.kind) && known.contains(id) { continue }
            changed.append(id)
        }
        var removed: [String] = []
        for (id, record) in records where !record.deleted && local[id] == nil && projects(record.kind, withRemote: withRemote)
            && record.kind != EmergencyStop.kind {
            if remoteFirst && remoteKinds.contains(record.kind) { continue }
            // Records this version cannot apply (newer format) are not deleted.
            guard applicable(record) else { continue }
            removed.append(id)
        }
        if !changed.isEmpty || !removed.isEmpty {
            clock += 1
            for id in changed {
                let item = local[id]!
                records[id] = SyncRecord(kind: item.kind, key: item.key, rev: clock, by: me, deleted: false, data: item.data)
            }
            for id in removed {
                let record = records[id]!
                records[id] = SyncRecord(kind: record.kind, key: record.key, rev: clock, by: me, deleted: true, data: nil)
            }
        }
        let mine = records

        // Merge.
        var winners = SyncMerge.winners([Array(records.values)] + remote)
        clock = max(clock, winners.values.map(\.rev).max() ?? 0)
        var overwritten: [String] = []
        for (id, record) in mine where record.by == me {
            guard let winner = winners[id], winner != record, winner.by != me else { continue }
            // Concurrent: lost a change made in this run, or a version with the same rev.
            guard changed.contains(id) || removed.contains(id) || winner.rev == record.rev else { continue }
            overwritten.append(local[id]?.label ?? label(record) ?? id)
        }

        // Apply what differs from the local state.
        let incoming = Set(winners.compactMap { id, winner -> String? in
            guard projects(winner.kind, withRemote: withRemote) else { return nil }
            if winner.deleted { return local[id] == nil ? nil : id }
            return local[id].map { SyncMerge.canonical($0.data) == SyncMerge.canonical(winner.data) } == true ? nil : id
        })
        let applied = winners.filter { mine[$0.key] != $0.value }.count
        let previousStop = data.notaus
        apply(&data, winners: winners, ids: incoming)
        renameCollisions(&data)
        let emergency = incoming.contains(EmergencyStop.recordID) ? data.notaus.map { EmergencyChange(previous: previousStop, adopted: $0) } : nil

        // Renames (and anything that did not round-trip) are local changes.
        let after = project(data)
        var bumped = false
        for (id, item) in after {
            if let winner = winners[id], !winner.deleted,
               SyncMerge.canonical(winner.data) == SyncMerge.canonical(item.data) { continue }
            if !bumped { clock += 1; bumped = true }
            winners[id] = SyncRecord(kind: item.kind, key: item.key, rev: clock, by: me, deleted: false, data: item.data)
        }
        EmergencyRecords.acknowledge(&winners, me: me, clock: &clock)

        state.records = winners
        state.clock = clock
        state.remoteSynced = withRemote
        data.sync = state
        return Reconciled(data: data, applied: applied, overwritten: overwritten.sorted(), emergency: emergency)
    }

    private static func projects(_ kind: String, withRemote: Bool) -> Bool {
        kind == "entry" || kind == "agent_key" || kind == EmergencyStop.kind || (withRemote && remoteKinds.contains(kind))
    }

    private static func project(_ data: VaultData) -> [String: Item] {
        var items: [Item] = []
        for entry in data.entries {
            if let json = json(entry) { items.append(Item(kind: "entry", key: entry.uid, data: json, label: entry.name)) }
        }
        for key in data.agentKeys {
            if let json = json(key) { items.append(Item(kind: "agent_key", key: key.id, data: json, label: key.name)) }
        }
        if let stop = data.notaus, let json = EmergencyRecords.json(stop) {
            items.append(Item(kind: EmergencyStop.kind, key: EmergencyStop.key, data: json, label: "Not-Aus"))
        }
        if let remote = data.remote {
            for device in remote.devices {
                if let json = json(device) { items.append(Item(kind: "remote_device", key: device.id, data: json, label: device.name)) }
            }
            if let apns = remote.apns, let json = json(apns) {
                items.append(Item(kind: "apns", key: "apns", data: json, label: "APNs"))
            }
            items.append(Item(kind: "ntfy", key: "ntfy", data: .object([
                "server": .string(remote.ntfyServer), "topic": .string(remote.ntfyTopic),
                "token": remote.ntfyToken.map(JSON.string) ?? .null,
            ]), label: "ntfy"))
        }
        return Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    }

    private static func apply(_ data: inout VaultData, winners: [String: SyncRecord], ids: Set<String>) {
        let records = ids.compactMap { winners[$0] }
        func merged<T>(_ local: [T], kind: String, key: (T) -> String, created: (T) -> Date, fix: (inout T, String) -> Void = { _, _ in })
            -> [T] where T: Decodable {
            var byKey: [String: T] = [:]
            var order: [String: Int] = [:]
            for (index, item) in local.enumerated() where byKey[key(item)] == nil {
                byKey[key(item)] = item
                order[key(item)] = index
            }
            for record in records where record.kind == kind {
                if record.deleted {
                    byKey[record.key] = nil
                } else if var item: T = decode(record.data) {
                    fix(&item, record.key)
                    byKey[record.key] = item
                }
            }
            return byKey.values.sorted {
                (created($0), order[key($0)] ?? Int.max, key($0)) < (created($1), order[key($1)] ?? Int.max, key($1))
            }
        }
        data.entries = merged(data.entries, kind: "entry", key: \.uid, created: \.created, fix: { $0.uid = $1 })
        data.agentKeys = merged(data.agentKeys, kind: "agent_key", key: \.id, created: \.created)
        // The Not-Aus is never deleted, only switched off.
        if let record = records.first(where: { $0.kind == EmergencyStop.kind && $0.key == EmergencyStop.key }), !record.deleted,
           let stop: EmergencyStop = decode(record.data) {
            data.notaus = stop
        }
        guard var remote = data.remote else { return }
        remote.devices = merged(remote.devices, kind: "remote_device", key: \.id, created: \.created)
        if let record = records.first(where: { $0.kind == "apns" }) {
            if record.deleted { remote.apns = nil } else if let apns: APNsSettings = decode(record.data) { remote.apns = apns }
        }
        if let record = records.first(where: { $0.kind == "ntfy" }), !record.deleted,
           case .string(let server)? = record.data?["server"], case .string(let topic)? = record.data?["topic"] {
            remote.ntfyServer = server
            remote.ntfyTopic = topic
            if case .string(let token)? = record.data?["token"] { remote.ntfyToken = token } else { remote.ntfyToken = nil }
        }
        data.remote = remote
    }

    /// Two uids with the same slug: the later created (whole seconds, then uid) gets "-2", "-3" ….
    private static func renameCollisions(_ data: inout VaultData) {
        var taken = Set(data.entries.map(\.id))
        var kept = Set<String>()
        let order = data.entries.indices.sorted {
            let lhs = data.entries[$0], rhs = data.entries[$1]
            return (lhs.created.timeIntervalSince1970.rounded(.down), lhs.uid) < (rhs.created.timeIntervalSince1970.rounded(.down), rhs.uid)
        }
        for index in order {
            let slug = data.entries[index].id
            if kept.insert(slug).inserted { continue }
            var number = 2
            while taken.contains("\(slug)-\(number)") { number += 1 }
            data.entries[index].id = "\(slug)-\(number)"
            taken.insert(data.entries[index].id)
            kept.insert(data.entries[index].id)
        }
    }

    private static func applicable(_ record: SyncRecord) -> Bool {
        switch record.kind {
        case "entry": (decode(record.data) as VaultEntry?) != nil
        case "agent_key": (decode(record.data) as StoredAgentKey?) != nil
        case "remote_device": (decode(record.data) as RemoteDevice?) != nil
        case "apns": (decode(record.data) as APNsSettings?) != nil
        case "ntfy": record.data?["topic"] != nil
        case EmergencyStop.kind: (decode(record.data) as EmergencyStop?) != nil
        default: false
        }
    }

    private static func label(_ record: SyncRecord) -> String? {
        if case .string(let name)? = record.data?["name"] { return name }
        return nil
    }

    private static func json<T: Encodable>(_ value: T) -> JSON? {
        (try? JSONEncoder.vault.encode(value)).flatMap(JSON.init(data:))
    }

    private static func decode<T: Decodable>(_ json: JSON?) -> T? {
        guard let json, json != .null else { return nil }
        return try? JSONDecoder.vault.decode(T.self, from: json.data())
    }

    // MARK: helpers

    /// New vault key with envelopes (vouched by the previous key) for every member that held a key and is not revoked.
    private static func rotate(state: SyncState, keys: [String: SymmetricKey], from previous: String, revoked: Set<String>,
                               folder: URL) throws -> (keyID: String, key: SymmetricKey) {
        let key = SyncFolder.newVaultKey()
        let keyID = SyncFolder.keyID(key)
        let holders = keys.keys.reduce(into: Set<String>()) { $0.formUnion(SyncFolder.envelopeHolders(keyID: $1, in: folder)) }
        var members = SyncFolder.members(folder).filter { holders.contains($0.id) && !revoked.contains($0.id) && $0.id != state.deviceID }
        let ownKey = try SoftwareAgreementKey(rawRepresentation: Data(base64Encoded: state.memberKey) ?? Data())
        members.append(SyncMember(id: state.deviceID, name: state.deviceName, platform: state.platform,
                                  publicKey: ownKey.publicKeyRaw.base64EncodedString(), created: Date()))
        try mapped {
            for member in members {
                try SyncFolder.writeEnvelope(vaultKey: key, keyID: keyID, to: member, from: state.deviceID, folder: folder,
                                             vouchedBy: keys[previous])
            }
        }
        return (keyID, key)
    }

    private static func pending(_ state: SyncState) -> [SyncMember] {
        guard let keyID = state.currentKeyID else { return [] }
        let folder = URL(fileURLWithPath: state.folder)
        let holders = SyncFolder.envelopeHolders(keyID: keyID, in: folder)
        return SyncFolder.members(folder).filter {
            $0.id != state.deviceID && !state.revoked.contains($0.id) && !holders.contains($0.id)
        }
    }

    private static func vaultKeys(_ state: SyncState) -> [String: SymmetricKey] {
        state.vaultKeys.compactMapValues { Data(base64Encoded: $0).map { SymmetricKey(data: $0) } }
    }

    private static func encode(_ key: SymmetricKey) -> String { key.withUnsafeBytes { Data($0) }.base64EncodedString() }

    private static func validate(name: String, platform: String) throws {
        guard RemoteDevice.isValidName(name) else { throw SyncError("invalid_name") }
        guard SyncMember.platforms.contains(platform) else { throw SyncError("invalid_platform") }
    }

    private static func checkExists(_ folder: URL) throws {
        var directory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: folder.path, isDirectory: &directory), directory.boolValue else {
            throw SyncError("folder_missing")
        }
    }

    private static func checkFolder(_ folder: URL) throws {
        try checkExists(folder)
        guard SyncFolder.isInitialized(folder) else { throw SyncError("folder_not_initialized") }
    }

    /// Vault and folder failures as `SyncError` codes (never with secrets).
    private static func mapped<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch let error as SyncError {
            throw error
        } catch let error as VaultFailure {
            throw SyncError(error.code)
        } catch let error as SyncFolderError {
            throw SyncError(error.code)
        } catch {
            throw SyncError("io_failed")
        }
    }

    private func mapped<T>(_ body: () throws -> T) throws -> T { try Self.mapped(body) }

    private func locked<T>(_ body: () throws -> T) throws -> T {
        try mutex.withLock { try Self.mapped(body) }
    }

    private func readableSnapshot() throws -> VaultData {
        guard vault.readable else { throw SyncError("vault_unreadable") }
        return vault.snapshot()
    }

    private func configuredState() throws -> SyncState {
        guard let state = try readableSnapshot().sync else { throw SyncError("not_configured") }
        return state
    }

    private func resetSession() {
        lastSeen = nil
        origins = [:]
        lastSync = nil
        lastError = nil
        attempted = false
        origin = nil
    }
}
