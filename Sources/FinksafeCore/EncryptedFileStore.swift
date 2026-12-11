import Crypto
import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#elseif canImport(Darwin)
import Darwin
#endif

/// The vault as one file (Linux, ADR 0005): "FSV1" + ChaChaPoly combined box (12-byte nonce, ciphertext, 16-byte tag),
/// the magic authenticated as associated data. The 32-byte key never lies next to the file: on Linux systemd hands it
/// over from `LoadCredentialEncrypted=` (bound to the TPM or the host key).
public struct EncryptedFileStore: SecretStore {
    public static let magic = Data("FSV1".utf8)
    public static let keySize = 32

    public struct Failure: Error, CustomStringConvertible {
        public let code: String
        init(_ code: String) { self.code = code }
        public var description: String { code }
    }

    public let file: URL
    private let key: SymmetricKey

    public init(file: URL, key: SymmetricKey) {
        self.file = file
        self.key = key
    }

    /// Key file with exactly `keySize` raw bytes. Throws `key_missing` or `key_invalid`; never reveals the content.
    public init(file: URL, keyFile: URL) throws {
        guard let data = try? Data(contentsOf: keyFile) else { throw Failure("key_missing") }
        guard data.count == Self.keySize else { throw Failure("key_invalid") }
        self.init(file: file, key: SymmetricKey(data: data))
    }

    public func load() throws -> Data? {
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        let data = try Data(contentsOf: file)
        guard data.count > Self.magic.count, data.prefix(Self.magic.count) == Self.magic else { throw Failure("vault_format") }
        let box = try ChaChaPoly.SealedBox(combined: Data(data.dropFirst(Self.magic.count)))
        return try ChaChaPoly.open(box, using: key, authenticating: Self.magic)
    }

    public func save(_ data: Data) throws {
        var bytes = Self.magic
        bytes.append(try ChaChaPoly.seal(data, using: key, authenticating: Self.magic).combined)
        try Self.writeAtomically(bytes, to: file)
    }

    public func remove() throws {
        guard unlink(file.path) == 0 || errno == ENOENT else { throw Failure("io_failed") }
    }

    /// Temp file (0600) in the same directory, fsync, rename, fsync of the directory.
    static func writeAtomically(_ bytes: Data, to file: URL) throws {
        let directory = file.deletingLastPathComponent().path
        let temp = directory + "/." + file.lastPathComponent + "." + SecureRandom.token(9) + ".tmp"
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Failure("io_failed") }
        var ok = bytes.withUnsafeBytes { buffer -> Bool in
            var offset = 0
            while offset < buffer.count {
                let written = write(fd, buffer.baseAddress! + offset, buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                offset += written
            }
            return true
        }
        ok = ok && fsync(fd) == 0
        ok = close(fd) == 0 && ok
        guard ok, rename(temp, file.path) == 0 else {
            unlink(temp)
            throw Failure("io_failed")
        }
        let dir = open(directory, O_RDONLY | O_CLOEXEC)
        if dir >= 0 {
            fsync(dir)
            close(dir)
        }
    }
}
