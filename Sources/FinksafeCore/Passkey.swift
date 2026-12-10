import CryptoKit
import Foundation
import Security

/// A passkey Finksafe holds for one site (ES256 / P-256). The private key never leaves the vault.
public struct StoredPasskey: Codable, Sendable, Equatable {
    public let credentialID: String   // base64url
    public let privateKey: String     // base64 raw P-256 scalar
    public let rpID: String
    public let userHandle: String?    // base64url
    public let created: Date
}

public struct PasskeyError: Error, CustomStringConvertible {
    public let message: String
    public var description: String { message }
}

/// Software WebAuthn authenticator: builds RegistrationResponseJSON / AuthenticationResponseJSON
/// for automated logins (attestation "none", user present + verified, sign count 0).
public enum Passkeys {
    public static func create(options: JSON, origin: String, defaultRPID: String) throws -> (passkey: StoredPasskey, response: JSON) {
        guard case .string(let challenge)? = options["challenge"] else { throw PasskeyError(message: "options without challenge") }
        if case .array(let params)? = options["pubKeyCredParams"],
           !params.contains(where: { $0["alg"] == .number(-7) }) {
            throw PasskeyError(message: "site does not accept ES256")
        }
        let rpID: String = {
            if case .string(let id)? = options["rp"]?["id"] { return id }
            return defaultRPID
        }()
        let userHandle: String? = {
            if case .string(let id)? = options["user"]?["id"] { return id }
            return nil
        }()

        let key = P256.Signing.PrivateKey()
        var credentialID = Data(count: 32)
        let count = credentialID.count
        _ = credentialID.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }

        let clientData = clientDataJSON(type: "webauthn.create", challenge: challenge, origin: origin)
        let publicKey = key.publicKey.rawRepresentation // x || y
        let cose = CBOR.map([
            (.int(1), .int(2)), (.int(3), .int(-7)), (.int(-1), .int(1)),
            (.int(-2), .bytes(publicKey.prefix(32))), (.int(-3), .bytes(publicKey.suffix(32))),
        ])
        var authData = Data(SHA256.hash(data: Data(rpID.utf8)))
        authData.append(0x45) // UP | UV | AT
        authData.append(contentsOf: [0, 0, 0, 0])
        authData.append(Data(count: 16)) // AAGUID
        authData.append(contentsOf: [UInt8(credentialID.count >> 8), UInt8(credentialID.count & 0xff)])
        authData.append(credentialID)
        authData.append(cose.encoded)
        let attestation = CBOR.map([
            (.text("fmt"), .text("none")), (.text("attStmt"), .map([])), (.text("authData"), .bytes(authData)),
        ]).encoded

        let id = Base64URL.encode(credentialID)
        let response: JSON = .object([
            "id": .string(id), "rawId": .string(id), "type": .string("public-key"),
            "response": .object([
                "clientDataJSON": .string(Base64URL.encode(clientData)),
                "attestationObject": .string(Base64URL.encode(attestation)),
                "authenticatorData": .string(Base64URL.encode(authData)),
                "publicKey": .string(Base64URL.encode(key.publicKey.derRepresentation)),
                "publicKeyAlgorithm": .number(-7),
                "transports": .array([.string("internal")]),
            ]),
            "clientExtensionResults": .object([:]),
            "authenticatorAttachment": .string("platform"),
        ])
        let passkey = StoredPasskey(
            credentialID: id, privateKey: key.rawRepresentation.base64EncodedString(),
            rpID: rpID, userHandle: userHandle, created: Date()
        )
        return (passkey, response)
    }

    public static func assert(options: JSON, passkey: StoredPasskey, origin: String) throws -> JSON {
        guard case .string(let challenge)? = options["challenge"] else { throw PasskeyError(message: "options without challenge") }
        if case .array(let allowed)? = options["allowCredentials"], !allowed.isEmpty,
           !allowed.contains(where: { $0["id"] == .string(passkey.credentialID) }) {
            throw PasskeyError(message: "site does not know this passkey")
        }
        let rpID: String = {
            if case .string(let id)? = options["rpId"] { return id }
            return passkey.rpID
        }()
        guard let raw = Data(base64Encoded: passkey.privateKey),
              let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) else {
            throw PasskeyError(message: "stored passkey unreadable")
        }
        let clientData = clientDataJSON(type: "webauthn.get", challenge: challenge, origin: origin)
        var authData = Data(SHA256.hash(data: Data(rpID.utf8)))
        authData.append(0x05) // UP | UV
        authData.append(contentsOf: [0, 0, 0, 0])
        let signature = try key.signature(for: authData + Data(SHA256.hash(data: clientData)))

        var response: [String: JSON] = [
            "authenticatorData": .string(Base64URL.encode(authData)),
            "clientDataJSON": .string(Base64URL.encode(clientData)),
            "signature": .string(Base64URL.encode(signature.derRepresentation)),
        ]
        if let handle = passkey.userHandle { response["userHandle"] = .string(handle) }
        return .object([
            "id": .string(passkey.credentialID), "rawId": .string(passkey.credentialID), "type": .string("public-key"),
            "response": .object(response),
            "clientExtensionResults": .object([:]),
            "authenticatorAttachment": .string("platform"),
        ])
    }

    static func clientDataJSON(type: String, challenge: String, origin: String) -> Data {
        func quoted(_ text: String) -> String {
            String(decoding: try! JSONSerialization.data(withJSONObject: text, options: [.fragmentsAllowed]), as: UTF8.self)
        }
        return Data(#"{"type":\#(quoted(type)),"challenge":\#(quoted(challenge)),"origin":\#(quoted(origin)),"crossOrigin":false}"#.utf8)
    }
}

/// Minimal CBOR encoder for WebAuthn structures.
indirect enum CBOR {
    case int(Int)
    case bytes(Data)
    case text(String)
    case map([(CBOR, CBOR)])

    var encoded: Data {
        switch self {
        case .int(let value):
            return value >= 0 ? Self.head(0, UInt64(value)) : Self.head(1, UInt64(-1 - value))
        case .bytes(let data):
            return Self.head(2, UInt64(data.count)) + data
        case .text(let text):
            let data = Data(text.utf8)
            return Self.head(3, UInt64(data.count)) + data
        case .map(let pairs):
            return pairs.reduce(Self.head(5, UInt64(pairs.count))) { $0 + $1.0.encoded + $1.1.encoded }
        }
    }

    private static func head(_ major: UInt8, _ value: UInt64) -> Data {
        let type = major << 5
        switch value {
        case ..<24: return Data([type | UInt8(value)])
        case ..<0x100: return Data([type | 24, UInt8(value)])
        case ..<0x10000: return Data([type | 25, UInt8(value >> 8), UInt8(value & 0xff)])
        case ..<0x1_0000_0000:
            return Data([type | 26] + (0..<4).reversed().map { UInt8((value >> (UInt64($0) * 8)) & 0xff) })
        default:
            return Data([type | 27] + (0..<8).reversed().map { UInt8((value >> (UInt64($0) * 8)) & 0xff) })
        }
    }
}
