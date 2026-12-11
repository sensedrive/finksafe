import Crypto
import FinksafeCore
import XCTest

final class EncryptedFileStoreTests: XCTestCase {
    func testRoundTripPrivateFileAndWrongKey() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("fsv-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("vault.fsv")
        let store = EncryptedFileStore(file: file, key: SymmetricKey(size: .bits256))
        XCTAssertNil(try store.load())

        let plaintext = Data(#"{"entries":[{"values":{"token":"geheim-123"}}]}"#.utf8)
        try store.save(plaintext)
        XCTAssertEqual(try store.load(), plaintext)
        let raw = try Data(contentsOf: file)
        XCTAssertEqual(raw.prefix(4), Data("FSV1".utf8))
        XCTAssertNil(raw.range(of: Data("geheim-123".utf8)))
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["vault.fsv"])

        XCTAssertThrowsError(try EncryptedFileStore(file: file, key: SymmetricKey(size: .bits256)).load())
        var tampered = raw
        tampered[tampered.count - 1] ^= 1
        try tampered.write(to: file)
        XCTAssertThrowsError(try store.load())

        let shortKey = directory.appendingPathComponent("short.key")
        try Data(count: 16).write(to: shortKey)
        XCTAssertThrowsError(try EncryptedFileStore(file: file, keyFile: shortKey)) {
            XCTAssertEqual(($0 as? EncryptedFileStore.Failure)?.code, "key_invalid")
        }
        XCTAssertThrowsError(try EncryptedFileStore(file: file, keyFile: directory.appendingPathComponent("missing"))) {
            XCTAssertEqual(($0 as? EncryptedFileStore.Failure)?.code, "key_missing")
        }
    }
}
