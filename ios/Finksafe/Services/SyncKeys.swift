import CryptoKit
import FinksafeSync
import Foundation
import LocalAuthentication
import Security

enum SyncKeyError: Error {
    case missing
    case noBiometry
    case keychain(OSStatus)
    case creation
}

/// The member key of this iPhone: a P-256 KeyAgreement key in the Secure Enclave (Face ID on every use). The simulator
/// has no Secure Enclave and uses a software key behind a Face ID check.
struct EnclaveAgreementKey: SyncAgreementKey, @unchecked Sendable {
    let publicKeyRaw: Data
    private let handle: Data
    /// An evaluated context: the key exchange then runs without asking again.
    private let context: LAContext

    fileprivate init(publicKeyRaw: Data, handle: Data, context: LAContext) {
        self.publicKeyRaw = publicKeyRaw
        self.handle = handle
        self.context = context
    }

    func sharedSecret(with peerRaw: Data) throws -> SharedSecret {
        let peer = try P256.KeyAgreement.PublicKey(rawRepresentation: peerRaw)
        #if targetEnvironment(simulator)
        return try P256.KeyAgreement.PrivateKey(rawRepresentation: handle).sharedSecretFromKeyAgreement(with: peer)
        #else
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: context)
            .sharedSecretFromKeyAgreement(with: peer)
        #endif
    }
}

/// Keychain items of the sync membership: the member key handle and the vault keys (ADR 0004).
enum SyncKeys {
    private static let service = "de.finksmart.finksafe.ios.sync"
    private static let memberAccount = "member"
    private static let vaultAccount = "vault-keys"

    static var memberKeyExists: Bool { load(memberAccount) != nil }

    /// Creates the member key, replacing an old one. Returns the public key (raw x||y).
    static func createMemberKey() throws -> Data {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            throw SyncKeyError.noBiometry
        }
        deleteAll()
        do {
            #if targetEnvironment(simulator)
            let key = P256.KeyAgreement.PrivateKey()
            try store(key.rawRepresentation, account: memberAccount, access: nil)
            #else
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: try accessControl([.privateKeyUsage, .biometryCurrentSet]))
            try store(key.dataRepresentation, account: memberAccount, access: nil)
            #endif
            return key.publicKey.rawRepresentation
        } catch let error as SyncKeyError {
            deleteAll()
            throw error
        } catch {
            deleteAll()
            throw SyncKeyError.creation
        }
    }

    /// The member key for one Face ID session (`context` from `authenticate`).
    static func memberKey(context: LAContext) throws -> EnclaveAgreementKey {
        guard let handle = load(memberAccount) else { throw SyncKeyError.missing }
        #if targetEnvironment(simulator)
        let publicKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: handle).publicKey
        #else
        let publicKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: context).publicKey
        #endif
        return EnclaveAgreementKey(publicKeyRaw: publicKey.rawRepresentation, handle: handle, context: context)
    }

    /// Face ID. The returned context then opens the member key and the vault keys without asking again.
    static func authenticate(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedCancelTitle = "Abbrechen"
        context.localizedReason = reason
        _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        return context
    }

    /// keyID → vault key. Reading needs an evaluated context (the item is bound to Face ID).
    static func vaultKeys(context: LAContext) throws -> [String: SymmetricKey] {
        var request = query(vaultAccount)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        request[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return [:] }
        guard status == errSecSuccess, let data = result as? Data else { throw SyncKeyError.keychain(status) }
        guard let stored = try? JSONDecoder().decode([String: Data].self, from: data) else { throw SyncKeyError.missing }
        return stored.mapValues { SymmetricKey(data: $0) }
    }

    static func storeVaultKeys(_ keys: [String: SymmetricKey]) throws {
        let data = try JSONEncoder().encode(keys.mapValues { $0.withUnsafeBytes { Data($0) } })
        SecItemDelete(query(vaultAccount) as CFDictionary)
        #if targetEnvironment(simulator)
        try store(data, account: vaultAccount, access: nil)
        #else
        try store(data, account: vaultAccount, access: try accessControl([.biometryCurrentSet]))
        #endif
    }

    static func deleteAll() {
        for account in [memberAccount, vaultAccount] {
            SecItemDelete(query(account) as CFDictionary)
        }
    }

    // MARK: keychain

    #if !targetEnvironment(simulator)
    private static func accessControl(_ flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil) else {
            throw SyncKeyError.creation
        }
        return access
    }
    #endif

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    private static func store(_ data: Data, account: String, access: SecAccessControl?) throws {
        var item = query(account)
        item[kSecValueData as String] = data
        if let access {
            item[kSecAttrAccessControl as String] = access
        } else {
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw SyncKeyError.keychain(status) }
    }

    private static func load(_ account: String) -> Data? {
        var request = query(account)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }
}
