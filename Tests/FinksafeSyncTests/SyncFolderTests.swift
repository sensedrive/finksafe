import Crypto
import XCTest
@testable import FinksafeSync

final class SyncFolderTests: XCTestCase {
    private var folder: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("finksafe-sync-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func member(_ key: SyncAgreementKey, id: String = SyncFolder.newDeviceID(), name: String = "Mac") -> SyncMember {
        SyncMember(id: id, name: name, platform: "macos", publicKey: key.publicKeyRaw.base64EncodedString(),
                   created: Date(timeIntervalSince1970: 1_800_000_000))
    }

    func testFingerprintAndKeyIDFormat() {
        XCTAssertEqual(SyncFolder.fingerprint(publicKeyRaw: Data()), "4OYM-IQUY-7QOB")
        XCTAssertEqual(SyncFolder.fingerprint(publicKeyRaw: Data(0..<64)), "7XVL-TLHT-OEBW")
        let fingerprint = SyncFolder.fingerprint(publicKeyRaw: SoftwareAgreementKey().publicKeyRaw)
        XCTAssertNotNil(fingerprint.range(of: "^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$", options: .regularExpression), fingerprint)
        XCTAssertEqual(SyncFolder.keyID(SymmetricKey(data: Data(count: 32))), "66687aadf862bd77")
        XCTAssertEqual(Base64URL.decode(SyncFolder.newDeviceID())?.count, 12)
    }

    func testInitializeAndMembers() throws {
        XCTAssertFalse(SyncFolder.isInitialized(folder))
        try SyncFolder.initialize(folder)
        XCTAssertTrue(SyncFolder.isInitialized(folder))
        let key = SoftwareAgreementKey()
        let mac = member(key)
        try SyncFolder.writeMember(mac, to: folder)
        // Unknown files, mismatching ids and invalid keys are ignored.
        try Data("x".utf8).write(to: folder.appendingPathComponent("members/notes.txt"))
        try Data("{}".utf8).write(to: folder.appendingPathComponent("members/broken.json"))
        var other = member(SoftwareAgreementKey())
        other.id = "someoneelse"
        try JSONEncoder().encode(other).write(to: folder.appendingPathComponent("members/impostor.json"))
        XCTAssertEqual(SyncFolder.members(folder), [mac])
        XCTAssertThrowsError(try SyncFolder.writeMember(member(key, id: "../x"), to: folder))
        let restored = try SoftwareAgreementKey(rawRepresentation: key.rawRepresentation)
        XCTAssertEqual(restored.publicKeyRaw, key.publicKeyRaw)
    }

    func testEnvelopeForMemberOnly() throws {
        try SyncFolder.initialize(folder)
        let bKey = SoftwareAgreementKey(), cKey = SoftwareAgreementKey()
        let b = member(bKey), c = member(cKey)
        let vaultKey = SyncFolder.newVaultKey()
        let keyID = SyncFolder.keyID(vaultKey)
        try SyncFolder.writeEnvelope(vaultKey: vaultKey, keyID: keyID, to: b, from: "aaaa", folder: folder)
        XCTAssertEqual(SyncFolder.envelopeKeyIDs(for: b.id, in: folder), [keyID])
        XCTAssertEqual(SyncFolder.envelopeHolders(keyID: keyID, in: folder), [b.id])
        let data = try XCTUnwrap(SyncFolder.envelope(for: b.id, keyID: keyID, in: folder))

        let opened = try SyncFolder.openEnvelope(data, with: bKey, deviceID: b.id)
        XCTAssertEqual(opened.keyID, keyID)
        XCTAssertEqual(SyncFolder.keyID(opened.vaultKey), keyID)

        XCTAssertThrowsError(try SyncFolder.openEnvelope(data, with: cKey, deviceID: b.id)) {
            XCTAssertEqual(($0 as? SyncFolderError)?.code, "envelope_failed")
        }
        XCTAssertThrowsError(try SyncFolder.openEnvelope(data, with: cKey, deviceID: c.id)) {
            XCTAssertEqual(($0 as? SyncFolderError)?.code, "wrong_member")
        }
        XCTAssertThrowsError(try SyncFolder.openEnvelope(Data("{}".utf8), with: bKey, deviceID: b.id)) {
            XCTAssertEqual(($0 as? SyncFolderError)?.code, "invalid_envelope")
        }
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var box = try XCTUnwrap(Data(base64Encoded: object["box"] as! String))
        box[0] ^= 1
        object["box"] = box.base64EncodedString()
        XCTAssertThrowsError(try SyncFolder.openEnvelope(JSONSerialization.data(withJSONObject: object), with: bKey, deviceID: b.id))
        // The key id must match the key.
        XCTAssertThrowsError(try SyncFolder.writeEnvelope(vaultKey: vaultKey, keyID: "0000000000000000", to: b, from: "aaaa", folder: folder))
    }

    func testRotationEnvelopeIsVouchedByPreviousKey() throws {
        let bKey = SoftwareAgreementKey()
        let b = member(bKey)
        let old = SyncFolder.newVaultKey(), new = SyncFolder.newVaultKey()
        let oldID = SyncFolder.keyID(old), newID = SyncFolder.keyID(new)
        try SyncFolder.writeEnvelope(vaultKey: new, keyID: newID, to: b, from: "aaaa", folder: folder, vouchedBy: old)
        let data = try XCTUnwrap(SyncFolder.envelope(for: b.id, keyID: newID, in: folder))
        XCTAssertEqual(SyncFolder.vouchingKeyID(data, keys: [oldID: old]), oldID)
        XCTAssertNil(SyncFolder.vouchingKeyID(data, keys: [newID: new, "1111111111111111": SyncFolder.newVaultKey()]))
        XCTAssertEqual(try SyncFolder.openEnvelope(data, with: bKey, deviceID: b.id).keyID, newID)

        try SyncFolder.writeEnvelope(vaultKey: old, keyID: oldID, to: b, from: "aaaa", folder: folder)
        XCTAssertNil(SyncFolder.vouchingKeyID(try XCTUnwrap(SyncFolder.envelope(for: b.id, keyID: oldID, in: folder)), keys: [newID: new]))
    }

    private func document(_ id: String, keyID: String, records: [SyncRecord] = []) -> DeviceDocument {
        DeviceDocument(device: .init(id: id, name: "Mac", platform: "macos", origin: nil), keyID: keyID,
                       written: Date(timeIntervalSince1970: 1_800_000_000), clock: 3, records: records, revoked: ["gone"])
    }

    func testDocumentsSealedAndTamperIgnored() throws {
        let key = SyncFolder.newVaultKey(), keyID = SyncFolder.keyID(key)
        let records = [
            SyncRecord(kind: "entry", key: "u1", rev: 3, by: "aaaa", deleted: false, data: .object(["name": .string("GitHub")])),
            SyncRecord(kind: "entry", key: "u2", rev: 2, by: "aaaa", deleted: true, data: nil),
        ]
        let a = document("aaaa", keyID: keyID, records: records)
        try SyncFolder.writeDocument(a, key: key, folder: folder)
        try SyncFolder.writeDocument(document("bbbb", keyID: keyID), key: key, folder: folder)
        try Data("ignored".utf8).write(to: folder.appendingPathComponent("devices/readme.txt"))

        var read = SyncFolder.readDocuments(folder, keys: [keyID: key])
        XCTAssertEqual(read.documents.map(\.device.id), ["aaaa", "bbbb"])
        XCTAssertEqual(read.documents.first, a)
        XCTAssertEqual(read.unreadable, [])

        let raw = try Data(contentsOf: folder.appendingPathComponent("devices/aaaa.fsync"))
        XCTAssertEqual(raw.prefix(4), Data("FSY1".utf8))
        XCTAssertNil(raw.range(of: Data("GitHub".utf8)))
        // Plaintext: tombstones carry an explicit null.
        let plain = String(decoding: try JSONEncoder().encode(records[1]), as: UTF8.self)
        XCTAssertTrue(plain.contains(#""data":null"#), plain)

        var tampered = try Data(contentsOf: folder.appendingPathComponent("devices/bbbb.fsync"))
        tampered[tampered.count - 20] ^= 0x01
        try tampered.write(to: folder.appendingPathComponent("devices/bbbb.fsync"))
        // Bound to the device id: a copy under another name does not open.
        try raw.write(to: folder.appendingPathComponent("devices/cccc.fsync"))
        try Data("FSY1".utf8).write(to: folder.appendingPathComponent("devices/dddd.fsync"))
        read = SyncFolder.readDocuments(folder, keys: [keyID: key])
        XCTAssertEqual(read.documents.map(\.device.id), ["aaaa"])
        XCTAssertEqual(read.unreadable, ["bbbb", "cccc", "dddd"])

        let other = SyncFolder.newVaultKey()
        read = SyncFolder.readDocuments(folder, keys: [SyncFolder.keyID(other): other])
        XCTAssertEqual(read.documents, [])
        XCTAssertEqual(read.unreadable.count, 4)
        // Previous keys still open older documents.
        read = SyncFolder.readDocuments(folder, keys: [SyncFolder.keyID(other): other, keyID: key])
        XCTAssertEqual(read.documents.map(\.device.id), ["aaaa"])
    }

    func testAtomicWritesLeaveNoPartialFiles() throws {
        let key = SyncFolder.newVaultKey(), keyID = SyncFolder.keyID(key)
        let big = (0..<300).map { SyncRecord(kind: "entry", key: "u\($0)", rev: UInt64($0), by: "aaaa", deleted: false,
                                               data: .object(["name": .string(String(repeating: "x", count: 200))])) }
        try SyncFolder.writeDocument(document("aaaa", keyID: keyID, records: big), key: key, folder: folder)
        let done = expectation(description: "writer")
        DispatchQueue.global().async {
            for clock in 0..<30 {
                var doc = self.document("aaaa", keyID: keyID, records: big)
                doc.clock = UInt64(clock)
                try? SyncFolder.writeDocument(doc, key: key, folder: self.folder)
            }
            done.fulfill()
        }
        for _ in 0..<200 {
            XCTAssertNotNil(SyncFolder.readDocument("aaaa", in: folder, keys: [keyID: key]))
        }
        wait(for: [done], timeout: 60)
        let names = try FileManager.default.contentsOfDirectory(atPath: folder.appendingPathComponent("devices").path)
        XCTAssertEqual(names, ["aaaa.fsync"])
    }

    func testMergeIsDeterministic() {
        func record(_ rev: UInt64, _ by: String, _ value: String?, deleted: Bool = false) -> SyncRecord {
            SyncRecord(kind: "entry", key: "u", rev: rev, by: by, deleted: deleted, data: value.map(JSON.string))
        }
        let sets: [[SyncRecord]] = [
            [record(2, "aaaa", "a2")],
            [record(3, "aaaa", "a3")],
            [record(3, "bbbb", "b3")],
            [record(1, "zzzz", "z1")],
        ]
        for permutation in [sets, sets.reversed(), [sets[2], sets[0], sets[3], sets[1]]] {
            XCTAssertEqual(SyncMerge.winners(Array(permutation))["entry/u"], record(3, "bbbb", "b3"))
        }
        // A tombstone wins like any version.
        XCTAssertEqual(SyncMerge.winners([[record(3, "bbbb", "b3")], [record(4, "aaaa", nil, deleted: true)]])["entry/u"]?.deleted, true)
        XCTAssertEqual(SyncMerge.canonical(nil), SyncMerge.canonical(.null))
        XCTAssertEqual(SyncMerge.canonical(.object(["b": .number(1), "a": .bool(true)])), Data(#"{"a":true,"b":1}"#.utf8))
    }

    func testJSONKeepsBehaviourAndIsCodable() throws {
        let parsed = try XCTUnwrap(JSON(data: Data(#"{"b":[1,true,"x",null,1.5],"a":{"c":"d"},"n":0}"#.utf8)))
        XCTAssertEqual(parsed["b"], .array([.number(1), .bool(true), .string("x"), .null, .number(1.5)]))
        XCTAssertEqual(parsed["n"], .number(0))
        XCTAssertEqual(parsed.value(at: "a.c"), .string("d"))
        XCTAssertEqual(parsed.value(at: "b.1"), .bool(true))
        XCTAssertEqual(parsed.text, #"{"a":{"c":"d"},"b":[1,true,"x",null,1.5],"n":0}"#)
        XCTAssertEqual(JSON.number(2).text, "2")

        let encoded = try JSONEncoder().encode(parsed)
        XCTAssertEqual(try JSONDecoder().decode(JSON.self, from: encoded), parsed)
        XCTAssertEqual(String(decoding: try JSONEncoder().encode(JSON.number(3)), as: UTF8.self), "3")
        XCTAssertEqual(try JSONDecoder().decode([String: JSON].self, from: Data(#"{"t":true,"o":1}"#.utf8)),
                       ["t": .bool(true), "o": .number(1)])
    }
}
