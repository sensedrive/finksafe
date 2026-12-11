import Crypto
import Foundation

/// The member's P-256 key agreement key: software on Mac/Linux, Secure Enclave on the iPhone.
public protocol SyncAgreementKey: Sendable {
    /// 64 bytes x||y.
    var publicKeyRaw: Data { get }
    func sharedSecret(with peerRaw: Data) throws -> SharedSecret
}

public struct SoftwareAgreementKey: SyncAgreementKey, @unchecked Sendable {
    private let key: P256.KeyAgreement.PrivateKey

    public init() { key = P256.KeyAgreement.PrivateKey() }
    public init(rawRepresentation: Data) throws { key = try P256.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation) }

    /// The private key (32 bytes) – secret.
    public var rawRepresentation: Data { key.rawRepresentation }
    public var publicKeyRaw: Data { key.publicKey.rawRepresentation }

    public func sharedSecret(with peerRaw: Data) throws -> SharedSecret {
        try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(rawRepresentation: peerRaw))
    }
}

/// `members/<id>.json`: a device that joined or asks to join.
public struct SyncMember: Codable, Sendable, Equatable {
    public static let platforms = ["macos", "linux", "ios"]

    public var id: String
    public var name: String
    public var platform: String
    /// base64 of raw P-256 x||y.
    public var publicKey: String
    public var created: Date

    public init(id: String, name: String, platform: String, publicKey: String, created: Date) {
        self.id = id
        self.name = name
        self.platform = platform
        self.publicKey = publicKey
        self.created = created
    }

    public var publicKeyRaw: Data? { Data(base64Encoded: publicKey).flatMap { $0.count == 64 ? $0 : nil } }

    private enum CodingKeys: String, CodingKey {
        case id, name, platform, publicKey = "public_key", created
    }
}

/// One synced object version; tombstones have `deleted` and no data.
public struct SyncRecord: Codable, Sendable, Equatable {
    public var kind: String
    public var key: String
    public var rev: UInt64
    /// Device that wrote this version.
    public var by: String
    public var deleted: Bool
    public var data: JSON?

    public init(kind: String, key: String, rev: UInt64, by: String, deleted: Bool, data: JSON?) {
        self.kind = kind
        self.key = key
        self.rev = rev
        self.by = by
        self.deleted = deleted
        self.data = data
    }

    /// Record identity "kind/key".
    public var id: String { kind + "/" + key }

    private enum CodingKeys: String, CodingKey { case kind, key, rev, by, deleted, data }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        kind = try container.decode(String.self, forKey: .kind)
        key = try container.decode(String.self, forKey: .key)
        rev = try container.decode(UInt64.self, forKey: .rev)
        by = try container.decode(String.self, forKey: .by)
        deleted = try container.decodeIfPresent(Bool.self, forKey: .deleted) ?? false
        data = try container.decodeIfPresent(JSON.self, forKey: .data)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(kind, forKey: .kind)
        try container.encode(key, forKey: .key)
        try container.encode(rev, forKey: .rev)
        try container.encode(by, forKey: .by)
        try container.encode(deleted, forKey: .deleted)
        if let data { try container.encode(data, forKey: .data) } else { try container.encodeNil(forKey: .data) }
    }
}

/// Plaintext of `devices/<id>.fsync`: the writer's full merged record set and its revocation view.
public struct DeviceDocument: Codable, Sendable, Equatable {
    public struct Device: Codable, Sendable, Equatable {
        public var id: String
        public var name: String
        public var platform: String
        /// Fernfreigabe origin of this device, if any.
        public var origin: String?

        public init(id: String, name: String, platform: String, origin: String?) {
            self.id = id
            self.name = name
            self.platform = platform
            self.origin = origin
        }

        private enum CodingKeys: String, CodingKey { case id, name, platform, origin }

        public func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(id, forKey: .id)
            try container.encode(name, forKey: .name)
            try container.encode(platform, forKey: .platform)
            if let origin { try container.encode(origin, forKey: .origin) } else { try container.encodeNil(forKey: .origin) }
        }
    }

    public var format: Int
    public var device: Device
    /// Vault key this document is sealed with.
    public var keyID: String
    public var written: Date
    public var clock: UInt64
    public var records: [SyncRecord]
    public var revoked: [String]

    public init(device: Device, keyID: String, written: Date, clock: UInt64, records: [SyncRecord], revoked: [String]) {
        format = 1
        self.device = device
        self.keyID = keyID
        self.written = written
        self.clock = clock
        self.records = records
        self.revoked = revoked
    }

    private enum CodingKeys: String, CodingKey {
        case format, device, keyID = "key_id", written, clock, records, revoked
    }
}

public enum SyncMerge {
    /// Winner per record identity ("kind/key"): higher rev, then larger `by`; never depends on input order.
    public static func winners(_ sets: [[SyncRecord]]) -> [String: SyncRecord] {
        var result: [String: SyncRecord] = [:]
        for set in sets {
            for record in set {
                let id = record.id
                if let current = result[id], !wins(record, over: current) { continue }
                result[id] = record
            }
        }
        return result
    }

    /// Whether `candidate` replaces `current`. Equal rev and writer normally means equal content; the last tie-breakers
    /// only keep the result deterministic if not.
    public static func wins(_ candidate: SyncRecord, over current: SyncRecord) -> Bool {
        if candidate.rev != current.rev { return candidate.rev > current.rev }
        // Not-Aus (ADR 0009): the same version as „active“ and „not active“ means active.
        if candidate.kind == "notaus", active(candidate) != active(current) { return active(candidate) }
        if candidate.by != current.by { return candidate.by > current.by }
        if candidate.deleted != current.deleted { return candidate.deleted }
        return canonical(current.data).lexicographicallyPrecedes(canonical(candidate.data))
    }

    private static func active(_ record: SyncRecord) -> Bool {
        !record.deleted && record.data?["active"] == .bool(true)
    }

    /// Sorted-keys JSON; nil and null are equal.
    public static func canonical(_ value: JSON?) -> Data { (value ?? .null).data() }
}
