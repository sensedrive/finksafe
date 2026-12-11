#if os(macOS)
import Foundation
import Security

/// Generic password in the user's login keychain (file-based keychain).
/// Items are created without an explicit access object, so macOS trusts only the
/// creating executable (by code signature). The broker creates and reads the item;
/// every other process gets a prompt, or with interaction disabled a refusal.
public struct KeychainStore: Sendable {
    public enum ReadResult: Equatable {
        case found(Data)
        case notFound
        case denied(OSStatus)
    }

    public struct Failure: Error, CustomStringConvertible {
        public let status: OSStatus
        public var description: String { "keychain status \(status)" }
    }

    /// SecKeychainSetUserInteractionAllowed is process-wide.
    private static let interactionLock = NSLock()

    public let service: String
    public let account: String

    public init(service: String, account: String) {
        self.service = service
        self.account = account
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    /// Reads the secret. Without user interaction a foreign or changed binary is refused, never prompted.
    public func read(allowUserInteraction: Bool = false) -> ReadResult {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if !allowUserInteraction {
            query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        }
        var result: CFTypeRef?
        let status = Self.withInteraction(allowUserInteraction) { SecItemCopyMatching(query as CFDictionary, &result) }
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { return .denied(status) }
            return .found(data)
        case errSecItemNotFound:
            return .notFound
        default:
            return .denied(status)
        }
    }

    public func readPassword() throws -> Data? {
        switch read() {
        case .found(let data): return data
        case .notFound: return nil
        case .denied(let status): throw Failure(status: status)
        }
    }

    /// Whether the item exists; reads attributes only, never the secret.
    public func exists() -> Bool {
        var query = baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        var result: CFTypeRef?
        return Self.withInteraction(false) { SecItemCopyMatching(query as CFDictionary, &result) } == errSecSuccess
    }

    /// Writes the item: updated in place when possible (no window without data),
    /// re-created when this binary may not update it (may prompt; only user-initiated paths get here).
    public func store(_ secret: Data) throws {
        let update = Self.withInteraction(false) {
            SecItemUpdate(baseQuery as CFDictionary, [kSecValueData as String: secret] as CFDictionary)
        }
        if update == errSecSuccess { return }
        if update != errSecItemNotFound { try delete(allowUserInteraction: true) }
        var query = baseQuery
        query[kSecValueData as String] = secret
        query[kSecAttrLabel as String] = "Finksafe (\(service))"
        let status = Self.withInteraction(true) { SecItemAdd(query as CFDictionary, nil) }
        guard status == errSecSuccess else { throw Failure(status: status) }
    }

    public func delete(allowUserInteraction: Bool) throws {
        let status = Self.withInteraction(allowUserInteraction) { SecItemDelete(baseQuery as CFDictionary) }
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure(status: status) }
    }

    private static func withInteraction<T>(_ allowed: Bool, _ body: () -> T) -> T {
        interactionLock.lock()
        defer { interactionLock.unlock() }
        SecKeychainSetUserInteractionAllowed(allowed)
        defer { SecKeychainSetUserInteractionAllowed(true) }
        return body()
    }
}
#endif
