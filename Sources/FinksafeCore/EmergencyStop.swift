// Not-Aus (ADR 0009): one state for the whole Verbund. Stored in the vault (survives a restart) and synced as the
// record `notaus/verbund`; every instance that took a version over acknowledges it with `notaus_ack/<device id>` in
// its own device document. Merging: higher version wins, on a tie „active“ wins (SyncMerge.wins).
// Direct way (ADR 0010): the record, sealed with the vault key, goes straight to the approval page of every other
// instance; whoever cannot open it with a key of the Verbund is no Verbund device.
import Crypto
import Foundation

/// The Not-Aus as stored in the vault and in the sync record (without its version: that is the record's rev).
public struct EmergencyStop: Codable, Sendable, Equatable {
    /// What agents read instead of `locked`.
    public static let message = "Not-Aus aktiv: Finksafe ist auf allen Instanzen gesperrt, bis ein Mensch ihn aufhebt."
    /// Ways a human changes it: the Mac app, the paired iPhone, finksafe-cli on Linux.
    public static let ways: Set<String> = ["app", "iphone", "cli"]
    static let kind = "notaus"
    static let key = "verbund"
    static let recordID = kind + "/" + key
    static let ackKind = "notaus_ack"

    public var active: Bool
    /// When it was triggered or lifted.
    public var time: Date
    /// Device that wrote this state, as it says itself (ADR 0010: „laut <Gerät>“); empty without a Verbund.
    public var deviceID: String
    public var deviceName: String
    /// `app`, `iphone` or `cli`.
    public var via: String

    public init(active: Bool, time: Date, deviceID: String, deviceName: String, via: String) {
        self.active = active
        self.time = time
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.via = via
    }

    private enum CodingKeys: String, CodingKey {
        case active, time, deviceID = "device_id", deviceName = "device_name", via
    }

    /// „App“, „iPhone“, „Terminal“ for the audit log.
    public var viaLabel: String {
        switch via {
        case "app": "App"
        case "iphone": "iPhone"
        case "cli": "Terminal"
        default: via
        }
    }
}

/// `notaus_ack/<device id>`: which version of the Not-Aus that device took over, and when.
public struct EmergencyAck: Codable, Sendable, Equatable {
    public var version: UInt64
    public var time: Date

    public init(version: UInt64, time: Date) {
        self.version = version
        self.time = time
    }
}

/// A Not-Aus state from another device, taken over in a sync run.
public struct EmergencyChange: Sendable, Equatable {
    public let previous: EmergencyStop?
    public let adopted: EmergencyStop
}

public struct EmergencyError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { code }
}

extension SyncState {
    /// Version (rev) of the Not-Aus record this device holds; nil before it was synced once.
    public var emergencyVersion: UInt64? {
        guard let record = records[EmergencyStop.recordID], !record.deleted else { return nil }
        return record.rev
    }

    /// Acknowledgements by device id (own one included).
    public var emergencyAcks: [String: EmergencyAck] {
        var acks: [String: EmergencyAck] = [:]
        for record in records.values where record.kind == EmergencyStop.ackKind && !record.deleted {
            if let ack: EmergencyAck = EmergencyRecords.decode(record.data) { acks[record.key] = ack }
        }
        return acks
    }
}

extension Vault {
    /// The one check „Not-Aus aktiv?“ of every way that opens access.
    public var emergencyActive: Bool { snapshot().notaus?.active == true }

    /// Triggers (`active`) or lifts the Not-Aus as a human on this device. Already in that state: nothing changes and
    /// the current state comes back. `deviceName` is used without a Verbund.
    @discardableResult
    public func setEmergency(active: Bool, via: String, deviceName: String) throws -> (state: EmergencyStop, changed: Bool) {
        guard EmergencyStop.ways.contains(via) else { throw EmergencyError("invalid_request") }
        // Whole seconds: the vault and the sync record store ISO 8601 without fractions.
        let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        return try mutate { data -> (EmergencyStop, Bool) in
            if let current = data.notaus, current.active == active { return (current, false) }
            // Never triggered and asked to lift: nothing to do either.
            if data.notaus == nil, !active {
                return (EmergencyStop(active: false, time: now, deviceID: data.sync?.deviceID ?? "", deviceName: deviceName, via: via), false)
            }
            let state = EmergencyStop(active: active, time: now, deviceID: data.sync?.deviceID ?? "",
                                      deviceName: data.sync?.deviceName ?? deviceName, via: via)
            data.notaus = state
            return (state, true)
        }
    }
}

/// Sync side of the Not-Aus, used by `SyncEngine.reconcile`.
enum EmergencyRecords {
    static func json(_ stop: EmergencyStop) -> JSON? {
        (try? JSONEncoder.vault.encode(stop)).flatMap(JSON.init(data:))
    }

    static func decode<T: Decodable>(_ json: JSON?) -> T? {
        guard let json, json != .null else { return nil }
        return try? JSONDecoder.vault.decode(T.self, from: json.data())
    }

    /// Gives a local change of the Not-Aus its version now (as the next sync run would) and acknowledges it, so the
    /// direct way can send it before the sync folder is read.
    static func stamp(_ stop: EmergencyStop, into state: inout SyncState, now: Date = Date()) {
        guard let data = json(stop) else { return }
        var clock = max(state.clock, state.records.values.map(\.rev).max() ?? 0)
        let current = state.records[EmergencyStop.recordID]
        if current.map({ $0.deleted || SyncMerge.canonical($0.data) != SyncMerge.canonical(data) }) ?? true {
            clock += 1
            state.records[EmergencyStop.recordID] = SyncRecord(kind: EmergencyStop.kind, key: EmergencyStop.key, rev: clock,
                                                               by: state.deviceID, deleted: false, data: data)
        }
        acknowledge(&state.records, me: state.deviceID, clock: &clock, now: now)
        state.clock = clock
    }

    /// Writes this device's acknowledgement when it holds a newer version than it acknowledged.
    static func acknowledge(_ winners: inout [String: SyncRecord], me: String, clock: inout UInt64, now: Date = Date()) {
        guard let record = winners[EmergencyStop.recordID], !record.deleted, (decode(record.data) as EmergencyStop?) != nil else { return }
        let id = EmergencyStop.ackKind + "/" + me
        if let existing: EmergencyAck = winners[id].flatMap({ $0.deleted ? nil : decode($0.data) }), existing.version >= record.rev { return }
        guard let data = (try? JSONEncoder.vault.encode(EmergencyAck(version: record.rev, time: now))).flatMap(JSON.init(data:)) else { return }
        clock += 1
        winners[id] = SyncRecord(kind: EmergencyStop.ackKind, key: me, rev: clock, by: me, deleted: false, data: data)
    }
}

// MARK: direct way (ADR 0010)

/// What the receiving instance answers on the direct way.
public struct EmergencyReceipt: Sendable, Equatable {
    /// The receiving device.
    public let deviceID: String
    /// Version of the Not-Aus it holds now (the sent one, or a newer one it already had).
    public let version: UInt64
    /// Set when it took the sent state over (lock down, audit); nil = it held that state or a newer one already.
    public let change: EmergencyChange?
    /// The sent record won the merge and was acknowledged: the acknowledgement still has to reach the sync folder.
    public let tookOver: Bool
}

/// `POST /api/notaus`: the record `notaus/verbund`, sealed with a vault key of the Verbund (ChaChaPoly, additional data
/// `finksafe-notaus-v1|<key id>`). Nothing in it is readable without that key.
enum EmergencyMessage {
    static let purpose = "finksafe-notaus-v1"

    private static func additionalData(_ keyID: String) -> Data { Data((purpose + "|" + keyID).utf8) }

    static func seal(_ record: SyncRecord, key: SymmetricKey, keyID: String) -> JSON? {
        guard let plain = try? JSONEncoder.vault.encode(record),
              let box = try? ChaChaPoly.seal(plain, using: key, authenticating: additionalData(keyID)) else { return nil }
        return .object(["v": .number(1), "key_id": .string(keyID), "box": .string(box.combined.base64EncodedString())])
    }

    /// The record if a held key opens it and it is a Not-Aus state; nil otherwise.
    static func open(_ message: JSON, keys: [String: SymmetricKey]) -> (keyID: String, record: SyncRecord, stop: EmergencyStop)? {
        guard message["v"] == .number(1), case .string(let keyID)? = message["key_id"], let key = keys[keyID],
              case .string(let text)? = message["box"], let combined = Data(base64Encoded: text),
              let box = try? ChaChaPoly.SealedBox(combined: combined),
              let plain = try? ChaChaPoly.open(box, using: key, authenticating: additionalData(keyID)),
              let record = try? JSONDecoder.vault.decode(SyncRecord.self, from: plain),
              record.kind == EmergencyStop.kind, record.key == EmergencyStop.key, !record.deleted,
              let stop: EmergencyStop = EmergencyRecords.decode(record.data)
        else { return nil }
        return (keyID, record, stop)
    }
}

extension SyncEngine {
    /// The Not-Aus state of this device, sealed for the direct way; a local change gets its version first. nil without
    /// a Verbund (or while waiting for approval) or without any state.
    public func emergencyMessage() -> JSON? {
        let sealed: (record: SyncRecord, keyID: String, key: SymmetricKey)?? = try? vault.mutate { data in
            guard var state = data.sync, let keyID = state.currentKeyID, let key = Self.vaultKeys(state)[keyID],
                  let stop = data.notaus else { return nil }
            EmergencyRecords.stamp(stop, into: &state)
            data.sync = state
            return state.records[EmergencyStop.recordID].map { ($0, keyID, key) }
        }
        guard let sealed = sealed ?? nil else { return nil }
        return EmergencyMessage.seal(sealed.record, key: sealed.key, keyID: sealed.keyID)
    }

    /// A state that came on the direct way: merged like one from the sync folder (higher version wins, on a tie
    /// „active“), taken over and acknowledged. nil = not openable with a key of the Verbund, sealed with a key a removed
    /// device holds, or written by a removed device – the caller answers 403 and records nothing.
    public func receiveEmergency(_ message: JSON) -> EmergencyReceipt? {
        guard vault.readable, let state = vault.snapshot().sync, state.currentKeyID != nil,
              let opened = EmergencyMessage.open(message, keys: Self.vaultKeys(state)),
              !state.revoked.contains(opened.record.by) else { return nil }
        let revoked = Set(state.revoked)
        if !revoked.isEmpty {
            let holders = SyncFolder.envelopeHolders(keyID: opened.keyID, in: URL(fileURLWithPath: state.folder))
            guard holders.isDisjoint(with: revoked) else { return nil }
        }
        let receipt: EmergencyReceipt?? = try? vault.mutate { data in
            guard var state = data.sync else { return nil }
            let previous = data.notaus
            // An own change not synced yet competes with its version, as in a sync run.
            if let previous { EmergencyRecords.stamp(previous, into: &state) }
            var change: EmergencyChange?
            let tookOver = state.records[EmergencyStop.recordID].map { SyncMerge.wins(opened.record, over: $0) } ?? true
            if tookOver {
                state.records[EmergencyStop.recordID] = opened.record
                var clock = max(state.clock, opened.record.rev)
                EmergencyRecords.acknowledge(&state.records, me: state.deviceID, clock: &clock)
                state.clock = clock
                data.notaus = opened.stop
                if previous != opened.stop { change = EmergencyChange(previous: previous, adopted: opened.stop) }
            }
            data.sync = state
            return EmergencyReceipt(deviceID: state.deviceID, version: state.emergencyVersion ?? opened.record.rev, change: change,
                                    tookOver: tookOver)
        }
        return receipt ?? nil
    }
}

/// One Finksafe instance of the Verbund as the Not-Aus display shows it.
public struct EmergencyInstance: Sendable, Equatable {
    public let id: String
    public let name: String
    public let platform: String
    public let isSelf: Bool
    /// When it acknowledged the current version (or a higher one); nil = „noch nicht erreicht“.
    public let confirmedAt: Date?
    /// Last written device document.
    public let lastSeen: Date?
    /// Its approval page, if it has one.
    public let origin: String?

    public var confirmed: Bool { confirmedAt != nil }
}

extension SyncStatus {
    /// Members running Finksafe (macOS, Linux; not the iPhone), not removed, with their acknowledgement of `stop`.
    /// `direct`: acknowledgements that came back on the direct way and are not in the sync folder yet.
    public func emergencyInstances(stop: EmergencyStop?, state: SyncState?, direct: [String: EmergencyAck] = [:]) -> [EmergencyInstance] {
        guard configured, let state else { return [] }
        let record = state.records[EmergencyStop.recordID]
        // A local change not synced yet has no version: only this device holds it.
        let synced = record.flatMap { EmergencyRecords.decode($0.data) as EmergencyStop? } == stop
        let version = synced ? state.emergencyVersion : nil
        var acks = state.emergencyAcks
        for (id, ack) in direct where ack.version > (acks[id]?.version ?? 0) { acks[id] = ack }
        return members.filter { !$0.revoked && ["macos", "linux"].contains($0.platform) }.map { member in
            var confirmedAt: Date?
            if let version, let ack = acks[member.id], ack.version >= version { confirmedAt = ack.time }
            if member.isSelf, confirmedAt == nil { confirmedAt = stop?.time }
            return EmergencyInstance(id: member.id, name: member.name, platform: member.platform, isSelf: member.isSelf,
                                     confirmedAt: confirmedAt, lastSeen: member.lastSeen, origin: member.origin)
        }
    }
}
