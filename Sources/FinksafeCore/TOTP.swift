import CryptoKit
import Foundation

/// RFC 6238 time-based one-time passwords, as used by authenticator apps.
public struct TOTP: Sendable, Equatable {
    public enum Algorithm: String, Sendable { case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512" }

    public let secret: Data
    public let digits: Int
    public let period: Int
    public let algorithm: Algorithm

    public init?(secret: Data, digits: Int = 6, period: Int = 30, algorithm: Algorithm = .sha1) {
        guard !secret.isEmpty, (6...8).contains(digits), (1...300).contains(period) else { return nil }
        self.secret = secret
        self.digits = digits
        self.period = period
        self.algorithm = algorithm
    }

    /// Accepts `otpauth://totp/…?secret=…` or a plain base32 secret (spaces allowed).
    public static func parse(_ input: String) -> TOTP? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.lowercased().hasPrefix("otpauth://") {
            guard let components = URLComponents(string: text), components.host?.lowercased() == "totp" else { return nil }
            let items = Dictionary((components.queryItems ?? []).map { ($0.name.lowercased(), $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
            guard let secret = items["secret"].flatMap(Base32.decode) else { return nil }
            let algorithm = items["algorithm"].flatMap { Algorithm(rawValue: $0.uppercased()) } ?? .sha1
            return TOTP(secret: secret, digits: Int(items["digits"] ?? "") ?? 6, period: Int(items["period"] ?? "") ?? 30, algorithm: algorithm)
        }
        return Base32.decode(text).flatMap { TOTP(secret: $0) }
    }

    /// Canonical form stored in the vault.
    public var uri: String {
        "otpauth://totp/Finksafe?secret=\(Base32.encode(secret))&digits=\(digits)&period=\(period)&algorithm=\(algorithm.rawValue)"
    }

    public func code(at date: Date) -> String {
        var counter = UInt64(max(0, date.timeIntervalSince1970) / Double(period)).bigEndian
        let message = Data(bytes: &counter, count: 8)
        let key = SymmetricKey(data: secret)
        let mac: [UInt8] = switch algorithm {
        case .sha1: Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256: Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512: Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0f)
        let binary = (UInt32(mac[offset] & 0x7f) << 24) | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8) | UInt32(mac[offset + 3])
        let modulus = UInt32(pow(10, Double(digits)))
        let code = String(binary % modulus)
        return String(repeating: "0", count: digits - code.count) + code
    }

    public func secondsRemaining(at date: Date) -> Int {
        period - Int(date.timeIntervalSince1970) % period
    }
}

public enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    public static func decode(_ text: String) -> Data? {
        let cleaned = text.uppercased().filter { !$0.isWhitespace && $0 != "=" && $0 != "-" }
        guard !cleaned.isEmpty else { return nil }
        var bytes: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0
        for character in cleaned {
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

    public static func encode(_ data: Data) -> String {
        var output = ""
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                output.append(alphabet[Int((buffer >> UInt32(bits)) & 0x1f)])
            }
        }
        if bits > 0 { output.append(alphabet[Int((buffer << UInt32(5 - bits)) & 0x1f)]) }
        return output
    }
}
