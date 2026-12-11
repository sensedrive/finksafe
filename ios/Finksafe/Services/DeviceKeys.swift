import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Which of the two device keys signs a call (local://iphone-contract.md, trust model).
enum KeyRole: String {
    /// No user presence: status, deny, lock, update_token, unpair.
    case device
    /// Face ID on every use: approve, grant.
    case approval
}

enum DeviceKeyError: Error {
    case missing
    case noBiometry
    case keychain(OSStatus)
    case creation
}

/// The two P-256 keys of this iPhone. On a device they live in the Secure Enclave and the keychain only holds their
/// encrypted handles; the simulator has no Secure Enclave and uses software keys behind a Face ID check.
enum DeviceKeys {
    private static let service = "de.finksmart.finksafe.ios.keys"

    static var exist: Bool {
        load(.device) != nil && load(.approval) != nil
    }

    /// Creates both keys, replacing old ones. Returns the public keys as base64 raw x||y.
    static func create() throws -> (device: String, approval: String) {
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            throw DeviceKeyError.noBiometry
        }
        delete()
        do {
            #if targetEnvironment(simulator)
            let device = P256.Signing.PrivateKey()
            let approval = P256.Signing.PrivateKey()
            try store(device.rawRepresentation, as: .device)
            try store(approval.rawRepresentation, as: .approval)
            #else
            let device = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(.device))
            let approval = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(.approval))
            try store(device.dataRepresentation, as: .device)
            try store(approval.dataRepresentation, as: .approval)
            #endif
            return (device.publicKey.rawRepresentation.base64EncodedString(),
                    approval.publicKey.rawRepresentation.base64EncodedString())
        } catch let error as DeviceKeyError {
            delete()
            throw error
        } catch {
            delete()
            throw DeviceKeyError.creation
        }
    }

    /// Face ID for the approval key. The returned context then signs without asking again.
    static func authenticate(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedCancelTitle = "Abbrechen"
        context.localizedReason = reason
        #if targetEnvironment(simulator)
        _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        #else
        _ = try await context.evaluateAccessControl(try accessControl(.approval), operation: .useKeySign, localizedReason: reason)
        #endif
        return context
    }

    /// ECDSA P-256 / SHA-256 signature (DER) over `message`. The approval key needs a context from `authenticate`.
    static func sign(_ message: Data, role: KeyRole, context: LAContext? = nil) throws -> Data {
        guard let data = load(role) else { throw DeviceKeyError.missing }
        #if targetEnvironment(simulator)
        if role == .approval, context == nil { throw LAError(.authenticationFailed) }
        let key = try P256.Signing.PrivateKey(rawRepresentation: data)
        #else
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data, authenticationContext: context)
        #endif
        return try key.signature(for: message).derRepresentation
    }

    static func delete() {
        for role in [KeyRole.device, .approval] {
            SecItemDelete(query(role) as CFDictionary)
        }
    }

    // MARK: keychain

    #if !targetEnvironment(simulator)
    private static func accessControl(_ role: KeyRole) throws -> SecAccessControl {
        let (protection, flags): (CFString, SecAccessControlCreateFlags) = switch role {
        case .device: (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage])
        case .approval: (kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet])
        }
        guard let access = SecAccessControlCreateWithFlags(nil, protection, flags, nil) else { throw DeviceKeyError.creation }
        return access
    }
    #endif

    private static func query(_ role: KeyRole) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: role.rawValue]
    }

    private static func store(_ data: Data, as role: KeyRole) throws {
        var item = query(role)
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw DeviceKeyError.keychain(status) }
    }

    private static func load(_ role: KeyRole) -> Data? {
        var request = query(role)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }
}

extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
