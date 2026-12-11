import CryptoKit
import Foundation

/// Names and field types of the plugins shipped with Finksafe (copied from the repo's plugins/ into the bundle).
/// Plugins installed only on a Mac are unknown here: their values all count as secret.
struct PluginCatalog {
    struct Field: Decodable {
        let key: String
        let label: String
        let type: String

        /// Secret and TOTP values are never shown, only copied.
        var isSecret: Bool { type == "secret" || type == "totp" }
    }

    struct Plugin: Decodable {
        let id: String
        let name: String
        let fields: [Field]
    }

    static let shared = PluginCatalog()

    let plugins: [String: Plugin]

    private init() {
        let urls = Bundle.main.urls(forResourcesWithExtension: "json", subdirectory: nil) ?? []
        var plugins: [String: Plugin] = [:]
        for url in urls {
            guard let data = try? Data(contentsOf: url), let plugin = try? JSONDecoder().decode(Plugin.self, from: data) else { continue }
            plugins[plugin.id] = plugin
        }
        self.plugins = plugins
    }
}

/// RFC 6238 code from the otpauth URI the vault stores (same rules as FinksafeCore's TOTP).
enum TOTPCode {
    static func now(_ uri: String, date: Date = .now) -> String? {
        let text = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        var secretText = text
        var digits = 6, period = 30, algorithm = "SHA1"
        if text.lowercased().hasPrefix("otpauth://") {
            guard let components = URLComponents(string: text), components.host?.lowercased() == "totp" else { return nil }
            let items = Dictionary((components.queryItems ?? []).map { ($0.name.lowercased(), $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
            secretText = items["secret"] ?? ""
            digits = Int(items["digits"] ?? "") ?? 6
            period = Int(items["period"] ?? "") ?? 30
            algorithm = (items["algorithm"] ?? "SHA1").uppercased()
        }
        guard let secret = base32(secretText), !secret.isEmpty, (6...8).contains(digits), (1...300).contains(period) else { return nil }
        var counter = UInt64(max(0, date.timeIntervalSince1970) / Double(period)).bigEndian
        let message = Data(bytes: &counter, count: 8)
        let key = SymmetricKey(data: secret)
        let mac: [UInt8] = switch algorithm {
        case "SHA256": Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case "SHA512": Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        default: Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0f)
        let binary = (UInt32(mac[offset] & 0x7f) << 24) | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8) | UInt32(mac[offset + 3])
        let code = String(binary % UInt32(pow(10, Double(digits))))
        return String(repeating: "0", count: digits - code.count) + code
    }

    private static func base32(_ text: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var bytes: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0
        for character in text.uppercased() where !character.isWhitespace && character != "=" && character != "-" {
            guard let value = alphabet.firstIndex(of: character) else { return nil }
            buffer = (buffer << 5) | UInt32(value)
            bits += 5
            if bits >= 8 {
                bits -= 8
                bytes.append(UInt8((buffer >> UInt32(bits)) & 0xff))
            }
        }
        return Data(bytes)
    }
}
