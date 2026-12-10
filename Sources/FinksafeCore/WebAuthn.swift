import CryptoKit
import Foundation

/// Relying-party side of WebAuthn for Fernfreigabe: ES256 (P-256) only, attestation "none" accepted,
/// user presence and user verification required.
public enum WebAuthn {
    public struct Failure: Error, Equatable, CustomStringConvertible {
        /// malformed, wrong_type, wrong_challenge, wrong_origin, wrong_rp, user_not_present, user_not_verified,
        /// unsupported_key, unknown_credential, bad_signature, replayed_counter
        public let code: String
        init(_ code: String) { self.code = code }
        public var description: String { code }
    }

    private static let flagUserPresent: UInt8 = 0x01
    private static let flagUserVerified: UInt8 = 0x04
    private static let flagAttestedData: UInt8 = 0x40

    /// Verifies a registration (navigator.credentials.create) response; returns the new credential.
    public static func verifyRegistration(_ response: JSON, challenge: String, origin: String, rpID: String) throws
        -> (id: String, publicKey: Data, signCount: UInt32) {
        guard response["type"] == .string("public-key"),
              case .string(let id)? = response["id"],
              let fields = response["response"] else { throw Failure("malformed") }
        _ = try clientData(fields["clientDataJSON"], type: "webauthn.create", challenge: challenge, origin: origin)

        guard case .string(let encoded)? = fields["attestationObject"],
              let attestationData = Base64URL.decode(encoded),
              case .map(let attestation) = try CBORReader.decode([UInt8](attestationData)),
              case .bytes(let authBytes)? = attestation.first(where: { $0.key == .text("authData") })?.value
        else { throw Failure("malformed") }
        let auth = try authData(authBytes, rpID: rpID)
        guard auth.flags & flagAttestedData != 0 else { throw Failure("malformed") }

        // Attested credential data: aaguid (16) | credIdLen (2) | credId | COSE key [| extensions]
        let rest = authBytes[37...]
        guard rest.count >= 18 else { throw Failure("malformed") }
        let start = rest.startIndex + 18
        let idLength = Int(rest[rest.startIndex + 16]) << 8 | Int(rest[rest.startIndex + 17])
        guard idLength > 0, rest.endIndex - start >= idLength else { throw Failure("malformed") }
        let credentialID = Data(authBytes[start..<start + idLength])
        guard Base64URL.encode(credentialID) == id else { throw Failure("malformed") }

        var reader = CBORReader(Array(authBytes[(start + idLength)...]))
        let publicKey = try coseKey(try reader.next())
        return (id, publicKey, auth.signCount)
    }

    /// Verifies an assertion (navigator.credentials.get) response against the enrolled credentials.
    public static func verifyAssertion(_ response: JSON, challenge: String, origin: String, rpID: String,
                                       credentials: [RemoteCredential]) throws -> (id: String, signCount: UInt32) {
        guard response["type"] == .string("public-key"),
              case .string(let id)? = response["id"],
              let fields = response["response"],
              case .string(let encodedAuth)? = fields["authenticatorData"],
              let authBytes = Base64URL.decode(encodedAuth),
              case .string(let encodedSignature)? = fields["signature"],
              let signatureData = Base64URL.decode(encodedSignature) else { throw Failure("malformed") }
        let client = try clientData(fields["clientDataJSON"], type: "webauthn.get", challenge: challenge, origin: origin)
        let auth = try authData([UInt8](authBytes), rpID: rpID)

        guard let credential = credentials.first(where: { $0.id == id }) else { throw Failure("unknown_credential") }
        guard let raw = Data(base64Encoded: credential.publicKey),
              let key = try? P256.Signing.PublicKey(rawRepresentation: raw) else { throw Failure("unsupported_key") }
        guard let signature = try? P256.Signing.ECDSASignature(derRepresentation: signatureData),
              key.isValidSignature(signature, for: authBytes + Data(SHA256.hash(data: client))) else {
            throw Failure("bad_signature")
        }
        if credential.signCount > 0 || auth.signCount > 0, auth.signCount <= credential.signCount {
            throw Failure("replayed_counter")
        }
        return (credential.id, auth.signCount)
    }

    /// base64url of 32 random bytes.
    public static func randomChallenge() -> String { SecureRandom.token(32) }

    // MARK: helpers

    /// Checks clientDataJSON and returns its raw bytes.
    private static func clientData(_ field: JSON?, type: String, challenge: String, origin: String) throws -> Data {
        guard case .string(let encoded)? = field,
              let data = Base64URL.decode(encoded),
              let client = JSON(data: data),
              case .string(let actualType)? = client["type"],
              case .string(let actualChallenge)? = client["challenge"],
              case .string(let actualOrigin)? = client["origin"] else { throw Failure("malformed") }
        guard actualType == type else { throw Failure("wrong_type") }
        guard actualChallenge == challenge else { throw Failure("wrong_challenge") }
        guard actualOrigin == origin, client["crossOrigin"] != .bool(true) else { throw Failure("wrong_origin") }
        return data
    }

    /// rpIdHash (32) | flags (1) | signCount (4, big endian) | …
    private static func authData(_ bytes: [UInt8], rpID: String) throws -> (flags: UInt8, signCount: UInt32) {
        guard bytes.count >= 37 else { throw Failure("malformed") }
        guard bytes[0..<32].elementsEqual(SHA256.hash(data: Data(rpID.utf8))) else { throw Failure("wrong_rp") }
        let flags = bytes[32]
        guard flags & flagUserPresent != 0 else { throw Failure("user_not_present") }
        guard flags & flagUserVerified != 0 else { throw Failure("user_not_verified") }
        let count = bytes[33..<37].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        return (flags, count)
    }

    /// COSE EC2 key (kty 2, alg -7, crv 1) → raw x||y of a valid P-256 point.
    private static func coseKey(_ value: CBORValue) throws -> Data {
        guard case .map(let pairs) = value else { throw Failure("unsupported_key") }
        func field(_ key: Int) -> CBORValue? { pairs.first(where: { $0.key == .int(key) })?.value }
        guard field(1) == .int(2), field(3) == .int(-7), field(-1) == .int(1),
              case .bytes(let x)? = field(-2), case .bytes(let y)? = field(-3),
              x.count == 32, y.count == 32 else { throw Failure("unsupported_key") }
        // rawRepresentation does not check the curve equation; decompressing x and comparing y does.
        let compressed = Data([y[31] & 1 == 0 ? 0x02 : 0x03] + x)
        guard let key = try? P256.Signing.PublicKey(compressedRepresentation: compressed),
              key.rawRepresentation == Data(x + y) else { throw Failure("unsupported_key") }
        return key.rawRepresentation
    }
}

/// Decoded CBOR item (the subset WebAuthn needs).
indirect enum CBORValue: Equatable {
    case int(Int)
    case bytes([UInt8])
    case text(String)
    case array([CBORValue])
    case map([CBORPair])
}

struct CBORPair: Equatable {
    let key: CBORValue
    let value: CBORValue
}

/// Minimal CBOR decoder: unsigned/negative ints, byte/text strings, arrays, maps; definite lengths only.
struct CBORReader {
    private let bytes: [UInt8]
    private var position = 0
    private static let maxDepth = 16

    init(_ bytes: [UInt8]) { self.bytes = bytes }

    /// Decodes exactly one item spanning all of `bytes`.
    static func decode(_ bytes: [UInt8]) throws -> CBORValue {
        var reader = CBORReader(bytes)
        let value = try reader.next()
        guard reader.position == bytes.count else { throw WebAuthn.Failure("malformed") }
        return value
    }

    /// Decodes the next item; trailing bytes stay unread.
    mutating func next() throws -> CBORValue { try item(depth: 0) }

    private mutating func item(depth: Int) throws -> CBORValue {
        guard depth < Self.maxDepth else { throw WebAuthn.Failure("malformed") }
        let initial = try byte()
        let major = initial >> 5
        let argument = try length(initial & 0x1f)
        switch major {
        case 0:
            guard argument <= UInt64(Int.max) else { throw WebAuthn.Failure("malformed") }
            return .int(Int(argument))
        case 1:
            guard argument <= UInt64(Int.max) else { throw WebAuthn.Failure("malformed") }
            return .int(-1 - Int(argument))
        case 2:
            return .bytes(try take(argument))
        case 3:
            guard let text = String(bytes: try take(argument), encoding: .utf8) else { throw WebAuthn.Failure("malformed") }
            return .text(text)
        case 4:
            let count = try elementCount(argument)
            var items: [CBORValue] = []
            items.reserveCapacity(count)
            for _ in 0..<count { items.append(try item(depth: depth + 1)) }
            return .array(items)
        case 5:
            let count = try elementCount(argument)
            var pairs: [CBORPair] = []
            pairs.reserveCapacity(count)
            for _ in 0..<count {
                let key = try item(depth: depth + 1)
                pairs.append(CBORPair(key: key, value: try item(depth: depth + 1)))
            }
            return .map(pairs)
        default:
            throw WebAuthn.Failure("malformed")
        }
    }

    private mutating func byte() throws -> UInt8 {
        guard position < bytes.count else { throw WebAuthn.Failure("malformed") }
        defer { position += 1 }
        return bytes[position]
    }

    private mutating func length(_ info: UInt8) throws -> UInt64 {
        switch info {
        case ..<24: return UInt64(info)
        case 24...27:
            var value: UInt64 = 0
            for _ in 0..<(1 << (info - 24)) { value = value << 8 | UInt64(try byte()) }
            return value
        default: throw WebAuthn.Failure("malformed") // indefinite lengths and reserved values
        }
    }

    private mutating func take(_ length: UInt64) throws -> [UInt8] {
        guard length <= UInt64(bytes.count - position) else { throw WebAuthn.Failure("malformed") }
        defer { position += Int(length) }
        return Array(bytes[position..<position + Int(length)])
    }

    /// Element count bounded by the remaining input (every item takes at least one byte).
    private func elementCount(_ argument: UInt64) throws -> Int {
        guard argument <= UInt64(bytes.count - position) else { throw WebAuthn.Failure("malformed") }
        return Int(argument)
    }
}
