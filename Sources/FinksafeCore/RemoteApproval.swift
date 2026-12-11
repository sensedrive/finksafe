import Foundation
import Security

/// A passkey enrolled for Fernfreigabe (the relying-party side: public key only).
public struct RemoteCredential: Codable, Sendable, Equatable {
    public let id: String          // credential id, base64url (no padding)
    public let publicKey: String   // base64 (standard) of raw P-256 x||y (64 bytes)
    public var name: String        // label shown in the app, 1...40 chars
    public var signCount: UInt32
    public let created: Date

    public init(id: String, publicKey: String, name: String, signCount: UInt32, created: Date) {
        self.id = id
        self.publicKey = publicKey
        self.name = name
        self.signCount = signCount
        self.created = created
    }
}

/// Fernfreigabe configuration stored in the vault.
public struct RemoteSettings: Codable, Sendable, Equatable {
    public static let defaultPort = 47124
    public static let defaultNtfyServer = "https://ntfy.sh"

    public var host: String          // tailnet DNS name without trailing dot; = WebAuthn rpID
    public var port: Int             // HTTPS port in the tailnet
    public var ntfyServer: String
    public var ntfyTopic: String
    public var ntfyToken: String?    // secret, never in status
    public var credentials: [RemoteCredential]
    public var devices: [RemoteDevice]   // paired iPhones
    public var apns: APNsSettings?       // nil = no Apple push

    public var origin: String { port == 443 ? "https://\(host)" : "https://\(host):\(port)" }
    public var rpID: String { host }

    public init(host: String, port: Int, ntfyServer: String, ntfyTopic: String, ntfyToken: String?, credentials: [RemoteCredential]) {
        self.host = host
        self.port = port
        self.ntfyServer = ntfyServer
        self.ntfyTopic = ntfyTopic
        self.ntfyToken = ntfyToken
        self.credentials = credentials
        self.devices = []
        self.apns = nil
    }

    private enum CodingKeys: String, CodingKey {
        case host, port, ntfyServer, ntfyTopic, ntfyToken, credentials, devices, apns
    }

    /// Vaults written before the iPhone app have no devices and no apns.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        host = try container.decode(String.self, forKey: .host)
        port = try container.decode(Int.self, forKey: .port)
        ntfyServer = try container.decode(String.self, forKey: .ntfyServer)
        ntfyTopic = try container.decode(String.self, forKey: .ntfyTopic)
        ntfyToken = try container.decodeIfPresent(String.self, forKey: .ntfyToken)
        credentials = try container.decode([RemoteCredential].self, forKey: .credentials)
        devices = try container.decodeIfPresent([RemoteDevice].self, forKey: .devices) ?? []
        apns = try container.decodeIfPresent(APNsSettings.self, forKey: .apns)
    }

    /// nil if valid, else "invalid_host", "invalid_port", "invalid_ntfy_server" or "invalid_ntfy_topic".
    /// An empty topic switches ntfy off.
    public func validationError() -> String? {
        if !Self.isValidHost(host) { return "invalid_host" }
        if !(1...65_535).contains(port) { return "invalid_port" }
        if !Self.isValidNtfyServer(ntfyServer) { return "invalid_ntfy_server" }
        if !ntfyTopic.isEmpty && !Self.isValidTopic(ntfyTopic) { return "invalid_ntfy_topic" }
        return nil
    }

    /// "finksafe-" + 22 random base64url chars.
    public static func randomTopic() -> String {
        "finksafe-" + Base64URL.encode(SecureRandom.bytes(16))
    }

    /// Lowercase DNS name with at least two labels, or "localhost".
    static func isValidHost(_ host: String) -> Bool {
        if host == "localhost" { return true }
        guard (1...253).contains(host.utf8.count) else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        return labels.allSatisfy { label in
            (1...63).contains(label.utf8.count)
                && label.first != "-" && label.last != "-"
                && label.utf8.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d }
        }
    }

    /// https://…, or http:// only for 127.0.0.1 / localhost.
    static func isValidNtfyServer(_ server: String) -> Bool {
        guard let url = URLComponents(string: server),
              let scheme = url.scheme?.lowercased(),
              let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else { return false }
        switch scheme {
        case "https": return true
        case "http": return host == "127.0.0.1" || host.lowercased() == "localhost"
        default: return false
        }
    }

    /// [A-Za-z0-9_-]{8,64}
    static func isValidTopic(_ topic: String) -> Bool {
        (8...64).contains(topic.utf8.count) && topic.utf8.allSatisfy {
            (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x5f || $0 == 0x2d
        }
    }
}

enum SecureRandom {
    static func bytes(_ count: Int) -> Data {
        var data = Data(count: count)
        _ = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        return data
    }

    /// base64url of `count` random bytes.
    static func token(_ count: Int = 16) -> String { Base64URL.encode(bytes(count)) }
}
