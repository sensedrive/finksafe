import Crypto
import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

public struct SyncFolderError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { code }
}

/// The shared sync folder (ADR 0003): marker, member files, key envelopes and sealed device documents. All writes are
/// atomic (temp file in the same directory + rename); unknown files are ignored.
public enum SyncFolder {
    public static let markerName = "finksafe-sync.json"
    /// Larger files are treated as unreadable.
    static let maxFileSize = 32 << 20
    private static let documentMagic = Data("FSY1".utf8)

    // MARK: identifiers

    /// base64url of 12 random bytes.
    public static func newDeviceID() -> String { Base64URL.encode(randomBytes(12)) }

    public static func newVaultKey() -> SymmetricKey { SymmetricKey(size: .bits256) }

    /// Hex of the first 8 bytes of SHA-256(key).
    public static func keyID(_ key: SymmetricKey) -> String {
        let digest = key.withUnsafeBytes { SHA256.hash(data: Data($0)) }
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    /// "ABCD-EFGH-IJKL": the first 12 base32 characters (RFC 4648) of SHA-256 of the raw public key.
    public static func fingerprint(publicKeyRaw: Data) -> String {
        let text = base32(Data(SHA256.hash(data: publicKeyRaw))).prefix(12)
        return stride(from: 0, to: 12, by: 4).map { offset in
            String(text.dropFirst(offset).prefix(4))
        }.joined(separator: "-")
    }

    /// base64url alphabet, 1...64 characters: safe as a file name.
    public static func isValidDeviceID(_ id: String) -> Bool {
        (1...64).contains(id.utf8.count) && id.utf8.allSatisfy {
            (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d || $0 == 0x5f
        }
    }

    static func isValidKeyID(_ id: String) -> Bool {
        id.utf8.count == 16 && id.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    // MARK: folder

    public static func isInitialized(_ folder: URL) -> Bool {
        guard let data = read(folder.appendingPathComponent(markerName)),
              let marker = try? decoder().decode(Marker.self, from: data) else { return false }
        return marker.format == 1
    }

    /// Creates the marker and the subfolders; keeps an existing marker.
    public static func initialize(_ folder: URL) throws {
        for sub in ["members", "keys", "devices"] {
            try FileManager.default.createDirectory(at: folder.appendingPathComponent(sub), withIntermediateDirectories: true)
        }
        if !isInitialized(folder) {
            try writeAtomically(encoder().encode(Marker(format: 1, created: Date())), to: folder.appendingPathComponent(markerName))
        }
    }

    // MARK: members

    /// Valid member files, oldest first.
    public static func members(_ folder: URL) -> [SyncMember] {
        let directory = folder.appendingPathComponent("members")
        return names(in: directory, suffix: ".json").compactMap { id -> SyncMember? in
            guard let data = read(directory.appendingPathComponent(id + ".json")),
                  let member = try? decoder().decode(SyncMember.self, from: data),
                  member.id == id, member.publicKeyRaw != nil else { return nil }
            return member
        }.sorted { ($0.created, $0.id) < ($1.created, $1.id) }
    }

    public static func writeMember(_ member: SyncMember, to folder: URL) throws {
        guard isValidDeviceID(member.id), member.publicKeyRaw != nil else { throw SyncFolderError("invalid_member") }
        try writeAtomically(encoder().encode(member), to: folder.appendingPathComponent("members/\(member.id).json"))
    }

    // MARK: envelopes

    public static func envelope(for deviceID: String, keyID: String, in folder: URL) -> Data? {
        guard isValidDeviceID(deviceID), isValidKeyID(keyID) else { return nil }
        return read(envelopeURL(deviceID: deviceID, keyID: keyID, folder: folder))
    }

    /// Key IDs that have an envelope for this device.
    public static func envelopeKeyIDs(for deviceID: String, in folder: URL) -> [String] {
        guard isValidDeviceID(deviceID) else { return [] }
        let keys = folder.appendingPathComponent("keys")
        return ((try? FileManager.default.contentsOfDirectory(atPath: keys.path)) ?? []).filter {
            isValidKeyID($0) && FileManager.default.fileExists(atPath: envelopeURL(deviceID: deviceID, keyID: $0, folder: folder).path)
        }.sorted()
    }

    /// Devices that have an envelope for this key.
    public static func envelopeHolders(keyID: String, in folder: URL) -> Set<String> {
        guard isValidKeyID(keyID) else { return [] }
        return Set(names(in: folder.appendingPathComponent("keys/\(keyID)"), suffix: ".key"))
    }

    /// Seals the vault key for one member. With `vouchedBy` (the previous vault key, on rotation) the nonce is derived
    /// from it, so members that hold the previous key can tell the new key comes from a member and not from someone who
    /// only has write access to the folder (`vouchingKeyID`).
    public static func writeEnvelope(vaultKey: SymmetricKey, keyID: String, to member: SyncMember, from deviceID: String,
                                     folder: URL, vouchedBy previous: SymmetricKey? = nil) throws {
        guard keyID == self.keyID(vaultKey), isValidDeviceID(member.id), let memberRaw = member.publicKeyRaw else {
            throw SyncFolderError("invalid_member")
        }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(rawRepresentation: memberRaw))
        let nonce = previous.map { vouchNonce($0, keyID: keyID, to: member.id) } ?? randomBytes(12)
        let sealed = try ChaChaPoly.seal(
            vaultKey.withUnsafeBytes { Data($0) }, using: envelopeKey(shared, keyID: keyID, to: member.id),
            nonce: ChaChaPoly.Nonce(data: nonce), authenticating: Data((keyID + "|" + member.id).utf8)
        )
        let envelope = Envelope(format: 1, keyID: keyID, to: member.id, from: deviceID,
                                ephemeral: ephemeral.publicKey.rawRepresentation.base64EncodedString(),
                                nonce: nonce.base64EncodedString(), box: (sealed.ciphertext + sealed.tag).base64EncodedString())
        try writeAtomically(encoder().encode(envelope), to: envelopeURL(deviceID: member.id, keyID: keyID, folder: folder))
    }

    /// Throws `invalid_envelope`, `wrong_member` or `envelope_failed` (not for this key or tampered).
    public static func openEnvelope(_ data: Data, with key: SyncAgreementKey, deviceID: String) throws -> (keyID: String, vaultKey: SymmetricKey) {
        guard let envelope = try? decoder().decode(Envelope.self, from: data), envelope.format == 1,
              isValidKeyID(envelope.keyID),
              let ephemeral = Data(base64Encoded: envelope.ephemeral), ephemeral.count == 64,
              let nonce = Data(base64Encoded: envelope.nonce), nonce.count == 12,
              let box = Data(base64Encoded: envelope.box), box.count > 16 else { throw SyncFolderError("invalid_envelope") }
        guard envelope.to == deviceID else { throw SyncFolderError("wrong_member") }
        do {
            let shared = try key.sharedSecret(with: ephemeral)
            let sealed = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: box.dropLast(16), tag: box.suffix(16))
            let raw = try ChaChaPoly.open(sealed, using: envelopeKey(shared, keyID: envelope.keyID, to: deviceID),
                                          authenticating: Data((envelope.keyID + "|" + deviceID).utf8))
            let vaultKey = SymmetricKey(data: raw)
            guard raw.count == 32, self.keyID(vaultKey) == envelope.keyID else { throw SyncFolderError("envelope_failed") }
            return (envelope.keyID, vaultKey)
        } catch {
            throw SyncFolderError("envelope_failed")
        }
    }

    /// The known key (other than the enclosed one) whose holder wrote this envelope on a key rotation; nil = not vouched.
    public static func vouchingKeyID(_ data: Data, keys: [String: SymmetricKey]) -> String? {
        guard let envelope = try? decoder().decode(Envelope.self, from: data),
              let nonce = Data(base64Encoded: envelope.nonce) else { return nil }
        return keys.keys.sorted().first { id in
            id != envelope.keyID && vouchNonce(keys[id]!, keyID: envelope.keyID, to: envelope.to) == nonce
        }
    }

    // MARK: device documents

    /// All device documents readable with one of `keys` (keyID → key); unreadable = device IDs of the others.
    public static func readDocuments(_ folder: URL, keys: [String: SymmetricKey]) -> (documents: [DeviceDocument], unreadable: [String]) {
        var documents: [DeviceDocument] = []
        var unreadable: [String] = []
        for id in names(in: folder.appendingPathComponent("devices"), suffix: ".fsync").sorted() {
            if let document = readDocument(id, in: folder, keys: keys) { documents.append(document) } else { unreadable.append(id) }
        }
        return (documents, unreadable)
    }

    public static func readDocument(_ deviceID: String, in folder: URL, keys: [String: SymmetricKey]) -> DeviceDocument? {
        guard isValidDeviceID(deviceID), let data = read(documentURL(deviceID, folder: folder)) else { return nil }
        return openDocument(data, deviceID: deviceID, keys: keys)
    }

    public static func writeDocument(_ doc: DeviceDocument, key: SymmetricKey, folder: URL) throws {
        guard isValidDeviceID(doc.device.id), doc.keyID == keyID(key) else { throw SyncFolderError("invalid_document") }
        let sealed = try ChaChaPoly.seal(encoder().encode(doc), using: key,
                                         authenticating: documentAAD(deviceID: doc.device.id, keyID: doc.keyID))
        try writeAtomically(documentMagic + sealed.combined, to: documentURL(doc.device.id, folder: folder))
    }

    static func openDocument(_ data: Data, deviceID: String, keys: [String: SymmetricKey]) -> DeviceDocument? {
        guard data.count > documentMagic.count + 28, data.prefix(4) == documentMagic,
              let sealed = try? ChaChaPoly.SealedBox(combined: data.dropFirst(4)) else { return nil }
        for (keyID, key) in keys {
            guard let plain = try? ChaChaPoly.open(sealed, using: key, authenticating: documentAAD(deviceID: deviceID, keyID: keyID)),
                  let document = try? decoder().decode(DeviceDocument.self, from: plain),
                  document.format == 1, document.device.id == deviceID, document.keyID == keyID else { continue }
            return document
        }
        return nil
    }

    // MARK: files

    /// Temp file in the same directory, then rename: readers never see a partial file.
    public static func writeAtomically(_ data: Data, to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let temp = directory.appendingPathComponent(".\(url.lastPathComponent).\(newDeviceID()).tmp")
        do {
            try data.write(to: temp)
            guard rename(temp.path, url.path) == 0 else { throw SyncFolderError("write_failed") }
        } catch {
            try? FileManager.default.removeItem(at: temp)
            throw error
        }
    }

    // MARK: private

    private struct Marker: Codable {
        let format: Int
        let created: Date
    }

    private struct Envelope: Codable {
        let format: Int
        let keyID: String
        let to: String
        let from: String
        let ephemeral: String
        let nonce: String
        let box: String

        enum CodingKeys: String, CodingKey { case format, keyID = "key_id", to, from, ephemeral, nonce, box }
    }

    private static func envelopeKey(_ shared: SharedSecret, keyID: String, to deviceID: String) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(keyID.utf8),
                                       sharedInfo: Data(("finksafe-sync-envelope|" + deviceID).utf8), outputByteCount: 32)
    }

    private static func vouchNonce(_ previous: SymmetricKey, keyID: String, to deviceID: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(("finksafe-sync-rotate|" + keyID + "|" + deviceID).utf8), using: previous).prefix(12))
    }

    private static func documentAAD(deviceID: String, keyID: String) -> Data {
        Data(("finksafe-sync-v1|" + deviceID + "|" + keyID).utf8)
    }

    private static func envelopeURL(deviceID: String, keyID: String, folder: URL) -> URL {
        folder.appendingPathComponent("keys/\(keyID)/\(deviceID).key")
    }

    private static func documentURL(_ deviceID: String, folder: URL) -> URL {
        folder.appendingPathComponent("devices/\(deviceID).fsync")
    }

    /// Valid device IDs of files `<id><suffix>` in a directory.
    private static func names(in directory: URL, suffix: String) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []).compactMap { name in
            guard name.hasSuffix(suffix) else { return nil }
            let id = String(name.dropLast(suffix.count))
            return isValidDeviceID(id) ? id : nil
        }
    }

    private static func read(_ url: URL) -> Data? {
        guard let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? NSNumber,
              size.intValue <= maxFileSize else { return nil }
        return try? Data(contentsOf: url)
    }

    private static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    private static func base32(_ data: Data) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var result = ""
        var buffer = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                result.append(alphabet[(buffer >> (bits - 5)) & 31])
                bits -= 5
            }
            buffer &= (1 << bits) - 1
        }
        if bits > 0 { result.append(alphabet[(buffer << (5 - bits)) & 31]) }
        return result
    }

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    private static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}
