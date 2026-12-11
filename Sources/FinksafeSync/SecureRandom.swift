import Foundation

/// Random bytes for keys, ids and tokens. SystemRandomNumberGenerator is the OS CSPRNG on every platform
/// (arc4random_buf on Apple, getrandom on Linux).
public enum SecureRandom {
    public static func bytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        var data = Data(count: count)
        data.withUnsafeMutableBytes { buffer in
            for index in buffer.indices { buffer[index] = generator.next() }
        }
        return data
    }

    /// base64url of `count` random bytes.
    public static func token(_ count: Int = 16) -> String { Base64URL.encode(bytes(count)) }
}
