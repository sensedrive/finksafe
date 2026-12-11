import CryptoKit
import Foundation

/// An iPhone paired for Fernfreigabe (public keys only; the private keys stay in its Secure Enclave).
public struct RemoteDevice: Codable, Sendable, Equatable {
    public static let environments = ["sandbox", "production"]

    public let id: String              // base64url of 12 random bytes
    public var name: String            // 1...40 printable chars
    public let deviceKey: String       // base64 raw P-256 x||y; status, deny, lock, update_token, unpair
    public let approvalKey: String     // base64 raw P-256 x||y; approve, grant (Face ID on the phone)
    public var apnsToken: String?      // hex, 64...200 chars [0-9a-f]
    public var apnsEnvironment: String // "sandbox" | "production"
    public let created: Date
    public var lastSeen: Date?

    public init(id: String, name: String, deviceKey: String, approvalKey: String, apnsToken: String?,
                apnsEnvironment: String, created: Date, lastSeen: Date? = nil) {
        self.id = id
        self.name = name
        self.deviceKey = deviceKey
        self.approvalKey = approvalKey
        self.apnsToken = apnsToken
        self.apnsEnvironment = apnsEnvironment
        self.created = created
        self.lastSeen = lastSeen
    }

    /// base64url of 12 random bytes.
    public static func newID() -> String { SecureRandom.token(12) }

    /// 1...40 characters, no control characters, not only whitespace.
    public static func isValidName(_ name: String) -> Bool {
        (1...40).contains(name.count)
            && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !name.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    /// [0-9a-f]{64,200}
    public static func isValidAPNsToken(_ token: String) -> Bool {
        (64...200).contains(token.utf8.count)
            && token.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    public static func isValidEnvironment(_ environment: String) -> Bool { environments.contains(environment) }
}

/// Credentials for sending Apple push notifications directly from the broker.
public struct APNsSettings: Codable, Sendable, Equatable {
    public static let defaultTopic = "de.finksmart.finksafe.ios"

    public var teamID: String       // [A-Z0-9]{10}
    public var keyID: String        // [A-Z0-9]{10}
    public var privateKey: String   // PEM of the .p8 (PKCS#8 EC P-256) – secret, never in status
    public var topic: String        // bundle id

    public init(teamID: String, keyID: String, privateKey: String, topic: String = APNsSettings.defaultTopic) {
        self.teamID = teamID
        self.keyID = keyID
        self.privateKey = privateKey
        self.topic = topic
    }

    /// nil if valid, else "invalid_team_id", "invalid_key_id", "invalid_apns_key" or "invalid_topic".
    public func validationError() -> String? {
        if !Self.isAppleID(teamID) { return "invalid_team_id" }
        if !Self.isAppleID(keyID) { return "invalid_key_id" }
        if signingKey() == nil { return "invalid_apns_key" }
        if !Self.isValidTopic(topic) { return "invalid_topic" }
        return nil
    }

    /// The parsed .p8 key; tolerates CRLF line ends and surrounding whitespace.
    func signingKey() -> P256.Signing.PrivateKey? {
        let pem = privateKey.replacingOccurrences(of: "\r\n", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        return try? P256.Signing.PrivateKey(pemRepresentation: pem)
    }

    /// [A-Z0-9]{10}
    static func isAppleID(_ value: String) -> Bool {
        value.utf8.count == 10 && value.utf8.allSatisfy { (0x41...0x5a).contains($0) || (0x30...0x39).contains($0) }
    }

    /// Reverse-DNS bundle id: ≥ 2 labels of [A-Za-z0-9-], ≤ 155 chars.
    static func isValidTopic(_ topic: String) -> Bool {
        guard (1...155).contains(topic.utf8.count) else { return false }
        let labels = topic.split(separator: ".", omittingEmptySubsequences: false)
        return labels.count >= 2 && labels.allSatisfy { label in
            !label.isEmpty && label.utf8.allSatisfy {
                (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d
            }
        }
    }
}
