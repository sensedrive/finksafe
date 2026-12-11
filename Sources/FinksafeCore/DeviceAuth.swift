import CryptoKit
import Foundation

/// Signatures of paired iPhones (Secure Enclave P-256 keys).
public enum DeviceAuth {
    public static let callPrefix = "finksafe-device-v1\n"
    public static let pairPrefix = "finksafe-pair-v1\n"

    /// ECDSA P-256 / SHA-256, signature DER (base64url). publicKey: base64 raw x||y. message: bytes as given.
    public static func verify(signature: String, message: Data, publicKey: String) -> Bool {
        guard let raw = Data(base64Encoded: publicKey), let key = onCurveKey(raw),
              let der = Base64URL.decode(signature),
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: der) else { return false }
        return key.isValidSignature(parsed, for: message)
    }

    /// Raw x||y (64 bytes, base64) from a key the client sends (raw 64 bytes, or X9.63 65 bytes 0x04||x||y), validated on-curve.
    public static func normalizePublicKey(_ base64: String) -> String? {
        guard let data = Base64URL.decode(base64) else { return nil }
        let raw: Data
        switch data.count {
        case 64: raw = data
        case 65 where data.first == 0x04: raw = data.dropFirst()
        default: return nil
        }
        return onCurveKey(raw)?.rawRepresentation.base64EncodedString()
    }

    /// CryptoKit's raw initializer does not reject off-curve points: rebuild y from x and the parity of y
    /// (fails when x has no point) and require it to match.
    static func onCurveKey(_ raw: Data) -> P256.Signing.PublicKey? {
        guard raw.count == 64 else { return nil }
        let bytes = Array(raw)
        let compressed = Data([0x02 | (bytes[63] & 1)] + bytes[0..<32])
        guard let key = try? P256.Signing.PublicKey(compressedRepresentation: compressed),
              key.rawRepresentation == Data(bytes) else { return nil }
        return key
    }
}
