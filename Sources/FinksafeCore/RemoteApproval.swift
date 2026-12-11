import Foundation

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

    public var host: String          // tailnet DNS name without trailing dot; = WebAuthn rpID
    public var port: Int             // HTTPS port in the tailnet
    public var credentials: [RemoteCredential]
    public var devices: [RemoteDevice]   // paired iPhones
    public var apns: APNsSettings?       // nil = no Apple push

    public var origin: String { port == 443 ? "https://\(host)" : "https://\(host):\(port)" }
    public var rpID: String { host }

    public init(host: String, port: Int, credentials: [RemoteCredential]) {
        self.host = host
        self.port = port
        self.credentials = credentials
        self.devices = []
        self.apns = nil
    }

    private enum CodingKeys: String, CodingKey {
        case host, port, credentials, devices, apns
    }

    /// Vaults written before the iPhone app have no devices and no apns.
    /// Vaults written before #19 also carry ntfyServer, ntfyTopic and ntfyToken; they are
    /// deliberately skipped here and dropped on the next save (ADR 0011).
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        host = try container.decode(String.self, forKey: .host)
        port = try container.decode(Int.self, forKey: .port)
        credentials = try container.decode([RemoteCredential].self, forKey: .credentials)
        devices = try container.decodeIfPresent([RemoteDevice].self, forKey: .devices) ?? []
        apns = try container.decodeIfPresent(APNsSettings.self, forKey: .apns)
    }

    /// nil if valid, else "invalid_host" or "invalid_port".
    public func validationError() -> String? {
        if !Self.isValidHost(host) { return "invalid_host" }
        if !(1...65_535).contains(port) { return "invalid_port" }
        return nil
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
}
