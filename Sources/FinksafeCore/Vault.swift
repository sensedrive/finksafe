import Crypto
import Foundation

public struct VaultEntry: Codable, Sendable, Equatable {
    /// Agent-facing slug; unique within the vault.
    public var id: String
    /// Sync identity (base64url of 12 random bytes); never changes.
    public var uid: String
    public var name: String
    public var plugin: String
    /// All non-passkey field values, secrets included. TOTP values are stored as canonical otpauth URIs.
    public var values: [String: String]
    public var passkeys: [String: StoredPasskey]
    public var created: Date
    /// Commands a human approved with „merken“ (docs/adr/0006); they run without asking while the entry is granted.
    public var commands: [RememberedCommand]

    public init(id: String, name: String, plugin: String, values: [String: String], passkeys: [String: StoredPasskey], created: Date,
                uid: String = VaultEntry.newUID(), commands: [RememberedCommand] = []) {
        self.id = id
        self.uid = uid
        self.name = name
        self.plugin = plugin
        self.values = values
        self.passkeys = passkeys
        self.created = created
        self.commands = commands
    }

    private enum CodingKeys: String, CodingKey { case id, uid, name, plugin, values, passkeys, created, commands }

    /// Vaults written before sync have no uid; the first sync stores the generated one.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        uid = try container.decodeIfPresent(String.self, forKey: .uid) ?? Self.newUID()
        name = try container.decode(String.self, forKey: .name)
        plugin = try container.decode(String.self, forKey: .plugin)
        values = try container.decode([String: String].self, forKey: .values)
        passkeys = try container.decode([String: StoredPasskey].self, forKey: .passkeys)
        created = try container.decode(Date.self, forKey: .created)
        commands = try container.decodeIfPresent([RememberedCommand].self, forKey: .commands) ?? []
    }

    /// Without remembered commands the entry encodes as before, so existing sync records do not change.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(uid, forKey: .uid)
        try container.encode(name, forKey: .name)
        try container.encode(plugin, forKey: .plugin)
        try container.encode(values, forKey: .values)
        try container.encode(passkeys, forKey: .passkeys)
        try container.encode(created, forKey: .created)
        if !commands.isEmpty { try container.encode(commands, forKey: .commands) }
    }

    public func command(_ fingerprint: String) -> RememberedCommand? { commands.first { $0.id == fingerprint } }

    /// base64url of 12 random bytes.
    public static func newUID() -> String { SecureRandom.token(12) }
}

public struct StoredAgentKey: Codable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let hash: String // hex SHA-256 of the key
    public let entries: [String]?
    public let created: Date

    public init(id: String, name: String, hash: String, entries: [String]?, created: Date) {
        self.id = id
        self.name = name
        self.hash = hash
        self.entries = entries
        self.created = created
    }
}

public struct VaultData: Codable, Sendable, Equatable {
    public var version = 1
    public var entries: [VaultEntry] = []
    public var agentKeys: [StoredAgentKey] = []
    /// HMAC key of the audit log (base64), created on first use.
    public var auditKey: String?
    /// Fernfreigabe settings and enrolled passkeys; nil while not configured.
    public var remote: RemoteSettings?
    /// Sync membership and merged records; nil while not syncing.
    public var sync: SyncState?
    /// Not-Aus of the Verbund (ADR 0009); nil until it was triggered once here or taken over.
    public var notaus: EmergencyStop?

    public init() {}

    public func entry(_ reference: String) -> VaultEntry? {
        entries.first { $0.id == reference } ?? entries.first { $0.name.caseInsensitiveCompare(reference) == .orderedSame }
    }
}

extension Vault {
    /// Key for the audit log chain; created and stored on first use. nil while the vault is unreadable.
    public func auditKey() -> SymmetricKey? {
        guard readable else { return nil }
        if let existing = snapshot().auditKey.flatMap({ Data(base64Encoded: $0) }) { return SymmetricKey(data: existing) }
        let bytes = SecureRandom.bytes(32)
        let created = try? mutate { data -> Data in
            if let existing = data.auditKey.flatMap({ Data(base64Encoded: $0) }) { return existing }
            data.auditKey = bytes.base64EncodedString()
            return bytes
        }
        return created.map { SymmetricKey(data: $0) }
    }
}

public protocol SecretStore: Sendable {
    /// nil = nothing stored. Throws when the store refuses access.
    func load() throws -> Data?
    func save(_ data: Data) throws
    func remove() throws
}

#if os(macOS)
extension KeychainStore: SecretStore {
    public func load() throws -> Data? { try readPassword() }
    public func save(_ data: Data) throws { try store(data) }
    public func remove() throws { try delete(allowUserInteraction: true) }
}
#endif

/// In-memory secret store for tests and the plugin test runner.
public final class MemoryStore: SecretStore, @unchecked Sendable {
    private let mutex = NSLock()
    private var data: Data?
    public init() {}
    public func load() throws -> Data? { mutex.withLock { data } }
    public func save(_ data: Data) throws { mutex.withLock { self.data = data } }
    public func remove() throws { mutex.withLock { data = nil } }
    public var raw: Data? { mutex.withLock { data } }
}

public struct VaultFailure: Error, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { code }
}

/// All secrets in one blob, held by one keychain item that only the broker can read.
/// If the item exists but is unreadable (e.g. broker re-signed), the vault refuses writes
/// so nothing gets overwritten; `reload(allowPrompt:)` lets the user grant access again.
public final class Vault: @unchecked Sendable {
    private let store: SecretStore
    private let mutex = NSLock()
    private var data = VaultData()
    private(set) public var readable = false

    public init(store: SecretStore) {
        self.store = store
        reload()
    }

    public func reload(allowPrompt: Bool = false) {
        mutex.withLock {
            do {
                let raw: Data?
                #if os(macOS)
                if allowPrompt, let keychain = store as? KeychainStore {
                    switch keychain.read(allowUserInteraction: true) {
                    case .found(let value): raw = value
                    case .notFound: raw = nil
                    case .denied(let status): throw KeychainStore.Failure(status: status)
                    }
                } else {
                    raw = try store.load()
                }
                #else
                raw = try store.load()
                #endif
                data = try raw.map { try JSONDecoder.vault.decode(VaultData.self, from: $0) } ?? VaultData()
                readable = true
                // Re-save after a prompted read so the item belongs to this broker again.
                if allowPrompt, raw != nil { try store.save(try JSONEncoder.vault.encode(data)) }
            } catch {
                readable = false
            }
        }
    }

    public func snapshot() -> VaultData { mutex.withLock { data } }

    @discardableResult
    public func mutate<T>(_ body: (inout VaultData) throws -> T) throws -> T {
        try mutex.withLock {
            guard readable else { throw VaultFailure("vault_unreadable") }
            var copy = data
            let result = try body(&copy)
            do {
                try store.save(try JSONEncoder.vault.encode(copy))
            } catch {
                throw VaultFailure("keychain_failed")
            }
            data = copy
            return result
        }
    }

    public func removeAll() throws {
        try mutex.withLock {
            try store.remove()
            data = VaultData()
            readable = true
        }
    }

    // MARK: agent keys

    public static let agentKeyPrefix = "fsk_"

    public func createAgentKey(name: String, entries: [String]?) throws -> (record: StoredAgentKey, secret: String) {
        let bytes = SecureRandom.bytes(32)
        let secret = Self.agentKeyPrefix + Base64URL.encode(bytes)
        let record = StoredAgentKey(
            id: "k" + String(Self.hash(secret).prefix(6)), name: name, hash: Self.hash(secret),
            entries: entries, created: Date()
        )
        try mutate { $0.agentKeys.append(record) }
        return (record, secret)
    }

    public func verifyAgentKey(_ secret: String) -> StoredAgentKey? {
        guard secret.hasPrefix(Self.agentKeyPrefix), secret.count < 200 else { return nil }
        let hash = Data(Self.hash(secret).utf8)
        return snapshot().agentKeys.first { constantTimeEquals(Data($0.hash.utf8), hash) }
    }

    static func hash(_ secret: String) -> String {
        SHA256.hash(data: Data(secret.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        return zip(lhs, rhs).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }
}

extension JSONEncoder {
    static var vault: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}

extension JSONDecoder {
    static var vault: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
