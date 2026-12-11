// Not-Aus (ADR 0009): one state for the whole Verbund. Stored in the vault (survives a restart) and synced as the
// record `notaus/verbund`; every instance that took a version over acknowledges it with `notaus_ack/<device id>` in
// its own device document. Merging: higher version wins, on a tie „active“ wins (SyncMerge.wins).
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
    public func emergencyInstances(stop: EmergencyStop?, state: SyncState?) -> [EmergencyInstance] {
        guard configured, let state else { return [] }
        let record = state.records[EmergencyStop.recordID]
        // A local change not synced yet has no version: only this device holds it.
        let synced = record.flatMap { EmergencyRecords.decode($0.data) as EmergencyStop? } == stop
        let version = synced ? state.emergencyVersion : nil
        let acks = state.emergencyAcks
        return members.filter { !$0.revoked && ["macos", "linux"].contains($0.platform) }.map { member in
            var confirmedAt: Date?
            if let version, let ack = acks[member.id], ack.version >= version { confirmedAt = ack.time }
            if member.isSelf, confirmedAt == nil { confirmedAt = stop?.time }
            return EmergencyInstance(id: member.id, name: member.name, platform: member.platform, isSelf: member.isSelf,
                                     confirmedAt: confirmedAt, lastSeen: member.lastSeen, origin: member.origin)
        }
    }
}
