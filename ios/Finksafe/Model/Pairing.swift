import Foundation

/// Parsed `finksafe://pair?o=<origin>&t=<token>` link from the Mac's QR code.
struct PairLink: Equatable, Identifiable {
    let origin: URL
    let token: String

    var id: String { token }
    var host: String { origin.host() ?? origin.absoluteString }

    init?(string: String) {
        guard let url = URL(string: string.trimmingCharacters(in: .whitespacesAndNewlines)) else { return nil }
        self.init(url: url)
    }

    init?(url: URL) {
        guard url.scheme?.lowercased() == "finksafe", url.host()?.lowercased() == "pair",
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              let originText = items.first(where: { $0.name == "o" })?.value,
              let token = items.first(where: { $0.name == "t" })?.value, !token.isEmpty,
              let origin = Self.origin(originText)
        else { return nil }
        self.origin = origin
        self.token = token
    }

    /// https anywhere (tailnet); plain http only for loopback (simulator against an e2e broker).
    static func origin(_ text: String) -> URL? {
        guard let parts = URLComponents(string: text), let scheme = parts.scheme?.lowercased(),
              let host = parts.host?.lowercased(), !host.isEmpty, parts.user == nil, parts.query == nil,
              parts.path.isEmpty || parts.path == "/"
        else { return nil }
        guard scheme == "https" || (scheme == "http" && (host == "127.0.0.1" || host == "localhost")) else { return nil }
        var clean = URLComponents()
        clean.scheme = scheme
        clean.host = host
        clean.port = parts.port
        return clean.url
    }
}

/// The pairing with one Mac. Not secret: the keys live in the keychain (DeviceKeys).
struct Pairing: Codable, Equatable {
    var origin: URL
    var deviceID: String
    var name: String
    var mac: String
    /// Push token the broker has for this device (nil = none sent yet).
    var apnsToken: String?

    private static let defaultsKey = "pairing"

    static func load() -> Pairing? {
        guard let data = UserDefaults.standard.data(forKey: defaultsKey) else { return nil }
        return try? JSONDecoder().decode(Pairing.self, from: data)
    }

    func save() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        UserDefaults.standard.set(data, forKey: Self.defaultsKey)
    }

    static func clear() {
        UserDefaults.standard.removeObject(forKey: defaultsKey)
    }
}
