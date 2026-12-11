import Crypto
import XCTest
@testable import FinksafeCore

final class SyncEngineTests: XCTestCase {
    private var folder: URL!

    private struct Device {
        let vault: Vault
        let engine: SyncEngine
        var id: String { vault.snapshot().sync!.deviceID }
        var data: VaultData { vault.snapshot() }

        @discardableResult
        func sync() throws -> SyncReport { try engine.sync(origin: nil) }

        func entry(_ slug: String) -> VaultEntry? { data.entries.first { $0.id == slug } }

        func edit(_ slug: String, password: String) throws {
            try vault.mutate { data in
                let index = data.entries.firstIndex { $0.id == slug }!
                data.entries[index].values["password"] = password
            }
        }
    }

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("finksafe-sync-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func device(remote: RemoteSettings? = nil, entries: [VaultEntry] = []) throws -> Device {
        let vault = Vault(store: MemoryStore())
        try vault.mutate { data in
            data.remote = remote
            data.entries = entries
        }
        return Device(vault: vault, engine: SyncEngine(vault: vault))
    }

    private func entry(_ slug: String, name: String, password: String, created: TimeInterval = 1_800_000_000) -> VaultEntry {
        VaultEntry(id: slug, name: name, plugin: "login", values: ["username": "martin", "password": password], passkeys: [:],
                   created: Date(timeIntervalSince1970: created))
    }

    private func remote(topic: String) -> RemoteSettings {
        RemoteSettings(host: "mac.ts.net", port: 47124, ntfyServer: "https://ntfy.sh", ntfyTopic: topic, ntfyToken: nil, credentials: [])
    }

    private func iPhone() -> RemoteDevice {
        RemoteDevice(id: RemoteDevice.newID(), name: "iPhone", deviceKey: "AAAA", approvalKey: "BBBB", apnsToken: nil,
                     apnsEnvironment: "production", created: Date(timeIntervalSince1970: 1_800_000_000))
    }

    /// A creates, B joins and A approves, C joins and B approves.
    private func group(_ a: Device, _ b: Device, _ c: Device? = nil) throws {
        try a.engine.create(folder: folder, deviceName: "Mac A", platform: "macos", origin: "https://a.ts.net:47124")
        let fingerprint = try b.engine.requestJoin(folder: folder, deviceName: "Mac B", platform: "macos")
        XCTAssertEqual(try b.sync().joined, false)
        let pending = a.engine.pendingMembers()
        XCTAssertEqual(pending.map(\.member.id), [b.id])
        XCTAssertEqual(pending.first?.fingerprint, fingerprint)
        XCTAssertNotNil(fingerprint.range(of: "^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$", options: .regularExpression))
        try a.engine.approve(memberID: b.id)
        XCTAssertEqual(a.engine.pendingMembers().count, 0)
        XCTAssertEqual(try b.sync().joined, true)
        guard let c else { return }
        _ = try c.engine.requestJoin(folder: folder, deviceName: "Linux C", platform: "linux")
        XCTAssertEqual(b.engine.pendingMembers().map(\.member.id), [c.id])
        try b.engine.approve(memberID: c.id)
        XCTAssertTrue(try c.sync().joined)
    }

    private func syncAll(_ devices: [Device], rounds: Int = 2) throws {
        for _ in 0..<rounds { for device in devices { try device.sync() } }
    }

    func testThreeDevicesPropagateEverything() throws {
        var remoteA = remote(topic: "finksafe-topic-a")
        let phone = iPhone()
        remoteA.devices = [phone]
        remoteA.apns = APNsSettings(teamID: "VFXBBQ3LQC", keyID: "ABC123DEFG", privateKey: "pem")
        remoteA.ntfyToken = "tk_secret"
        let a = try device(remote: remoteA, entries: [entry("github", name: "GitHub", password: "pw-a")])
        let agentKey = try a.vault.createAgentKey(name: "Claude", entries: ["github"]).record
        let b = try device(remote: remote(topic: "finksafe-topic-b"))
        let c = try device()
        try group(a, b, c)
        try syncAll([a, b, c])

        for other in [b, c] {
            XCTAssertEqual(other.data.entries, a.data.entries)
            XCTAssertEqual(other.data.agentKeys.map(\.hash), [agentKey.hash])
        }
        // B had Fernfreigabe already: the synced settings replace its own instead of being deleted.
        XCTAssertEqual(b.data.remote?.devices.map(\.id), [phone.id])
        XCTAssertEqual(b.data.remote?.apns, remoteA.apns)
        XCTAssertEqual(b.data.remote?.ntfyTopic, "finksafe-topic-a")
        XCTAssertEqual(b.data.remote?.ntfyToken, "tk_secret")
        XCTAssertEqual(b.data.remote?.host, "mac.ts.net")
        // C has no Fernfreigabe: keeps the records, deletes nothing.
        XCTAssertNil(c.data.remote)
        XCTAssertEqual(c.data.sync?.records["remote_device/\(phone.id)"]?.deleted, false)
        XCTAssertEqual(a.data.remote?.devices.map(\.id), [phone.id])
        XCTAssertNotNil(a.data.remote?.apns)

        // C sets up Fernfreigabe later and takes the synced devices.
        try c.vault.mutate { $0.remote = self.remote(topic: "finksafe-topic-c") }
        try syncAll([c, a, b])
        XCTAssertEqual(c.data.remote?.devices.map(\.id), [phone.id])
        XCTAssertEqual(c.data.remote?.ntfyTopic, "finksafe-topic-a")
        XCTAssertEqual(a.data.remote?.devices.map(\.id), [phone.id])

        // A new device paired on B reaches A.
        let second = iPhone()
        try b.vault.mutate { $0.remote?.devices.append(second) }
        try syncAll([b, a])
        XCTAssertEqual(Set(a.data.remote?.devices.map(\.id) ?? []), [phone.id, second.id])

        let status = a.engine.status()
        XCTAssertTrue(status.configured)
        XCTAssertTrue(status.joined)
        XCTAssertEqual(Set(status.members.map(\.id)), [a.id, b.id, c.id])
        XCTAssertEqual(status.members.first { $0.isSelf }?.id, a.id)
        XCTAssertEqual(status.pending.count, 0)
        XCTAssertTrue(status.members.allSatisfy { $0.lastSeen != nil && !$0.revoked })
        XCTAssertEqual(status.members.first { $0.id == b.id }?.fingerprint, b.engine.status().fingerprint)
        XCTAssertNil(status.lastError)

        // Nothing changed: no rewrite.
        XCTAssertFalse(try a.sync().written)
    }

    func testEditsDeletionsAndConflicts() throws {
        let a = try device(entries: [entry("github", name: "GitHub", password: "v1")])
        let b = try device(), c = try device()
        try group(a, b, c)
        try syncAll([a, b, c])
        let uid = try XCTUnwrap(a.entry("github")?.uid)

        // Edit on B wins on A.
        try b.edit("github", password: "v2")
        XCTAssertTrue(try b.sync().written)
        let applied = try a.sync()
        XCTAssertEqual(applied.applied, 1)
        XCTAssertEqual(a.entry("github")?.values["password"], "v2")

        // Concurrent edits: same rev, the larger device id wins everywhere.
        try a.edit("github", password: "from-a")
        try b.edit("github", password: "from-b")
        let reportA1 = try a.sync()
        let reportB = try b.sync()
        let reportA2 = try a.sync()
        try c.sync()
        let expected = a.id > b.id ? "from-a" : "from-b"
        for device in [a, b, c] { XCTAssertEqual(device.entry("github")?.values["password"], expected) }
        let lost = a.id > b.id ? reportB.overwritten : reportA1.overwritten + reportA2.overwritten
        XCTAssertEqual(lost, ["GitHub"])
        let won = a.id > b.id ? reportA1.overwritten + reportA2.overwritten : reportB.overwritten
        XCTAssertEqual(won, [])

        // Deletion travels as a tombstone.
        try a.vault.mutate { $0.entries.removeAll { $0.id == "github" } }
        try syncAll([a, b, c])
        for device in [a, b, c] {
            XCTAssertNil(device.entry("github"))
            XCTAssertEqual(device.data.sync?.records["entry/\(uid)"]?.deleted, true)
            XCTAssertNil(device.data.sync?.records["entry/\(uid)"]?.data)
        }
    }

    func testSlugCollisionRenamesLaterEntry() throws {
        let a = try device(), b = try device()
        try group(a, b)
        try syncAll([a, b])
        try a.vault.mutate { $0.entries.append(self.entry("mail", name: "Mail A", password: "a", created: 1_800_000_000)) }
        try b.vault.mutate { $0.entries.append(self.entry("mail", name: "Mail B", password: "b", created: 1_800_000_100)) }
        try syncAll([a, b, a, b])
        for device in [a, b] {
            XCTAssertEqual(device.entry("mail")?.name, "Mail A")
            XCTAssertEqual(device.entry("mail-2")?.name, "Mail B")
            XCTAssertEqual(device.data.entries.count, 2)
        }
        XCTAssertEqual(a.data.entries, b.data.entries)
    }

    func testRemoveRotatesKey() throws {
        let a = try device(entries: [entry("github", name: "GitHub", password: "v1")])
        let b = try device(), c = try device()
        try group(a, b, c)
        try syncAll([a, b, c])
        let oldKey = try XCTUnwrap(a.data.sync?.currentKeyID)

        try a.engine.remove(memberID: c.id)
        let newKey = try XCTUnwrap(a.data.sync?.currentKeyID)
        XCTAssertNotEqual(newKey, oldKey)
        XCTAssertEqual(SyncFolder.envelopeHolders(keyID: newKey, in: folder), [a.id, b.id])
        XCTAssertThrowsError(try a.engine.approve(memberID: c.id)) { XCTAssertEqual(($0 as? SyncError)?.code, "unknown_member") }

        try b.sync()
        XCTAssertEqual(b.data.sync?.currentKeyID, newKey)
        XCTAssertEqual(b.data.sync?.revoked, [c.id])

        try a.vault.mutate { $0.entries.append(self.entry("bank", name: "Bank", password: "secret")) }
        try syncAll([a, b])
        XCTAssertNotNil(b.entry("bank"))
        try b.edit("github", password: "v2")
        try syncAll([b, a])
        XCTAssertEqual(a.entry("github")?.values["password"], "v2")

        let reportC = try c.sync()
        XCTAssertEqual(Set(reportC.unreadable), [a.id, b.id])
        XCTAssertNil(c.entry("bank"))
        XCTAssertEqual(c.entry("github")?.values["password"], "v1")
        let cKeys = try XCTUnwrap(c.data.sync?.vaultKeys).compactMapValues { Data(base64Encoded: $0).map(SymmetricKey.init) }
        XCTAssertTrue(SyncFolder.readDocuments(folder, keys: cKeys).documents.allSatisfy { $0.device.id == c.id })

        // C keeps writing with the old key; A and B ignore it.
        try c.edit("github", password: "evil")
        try c.sync()
        try syncAll([a, b])
        XCTAssertEqual(a.entry("github")?.values["password"], "v2")
        XCTAssertEqual(a.engine.status().members.first { $0.id == c.id }?.revoked, true)
    }

    func testTamperedDeviceFileIsIgnored() throws {
        let a = try device(entries: [entry("github", name: "GitHub", password: "v1")])
        let b = try device()
        try group(a, b)
        try syncAll([a, b])
        try b.edit("github", password: "v2")
        try b.sync()
        let file = folder.appendingPathComponent("devices/\(b.id).fsync")
        var raw = try Data(contentsOf: file)
        raw[raw.count / 2] ^= 0xff
        try raw.write(to: file)

        let report = try a.sync()
        XCTAssertEqual(report.unreadable, [b.id])
        XCTAssertEqual(a.entry("github")?.values["password"], "v1")
        try Data("garbage".utf8).write(to: file)
        XCTAssertEqual(try a.sync().unreadable, [b.id])
    }

    func testErrorsAndLeave() throws {
        let a = try device(), b = try device()
        XCTAssertThrowsError(try a.sync()) { XCTAssertEqual(($0 as? SyncError)?.code, "not_configured") }
        XCTAssertThrowsError(try b.engine.requestJoin(folder: folder, deviceName: "B", platform: "macos")) {
            XCTAssertEqual(($0 as? SyncError)?.code, "folder_not_initialized")
        }
        XCTAssertThrowsError(try a.engine.create(folder: folder.appendingPathComponent("missing"), deviceName: "A",
                                                 platform: "macos", origin: nil)) {
            XCTAssertEqual(($0 as? SyncError)?.code, "folder_missing")
        }
        try a.engine.create(folder: folder, deviceName: "A", platform: "macos", origin: nil)
        XCTAssertThrowsError(try a.engine.create(folder: folder, deviceName: "A", platform: "macos", origin: nil)) {
            XCTAssertEqual(($0 as? SyncError)?.code, "already_configured")
        }
        _ = try b.engine.requestJoin(folder: folder, deviceName: "B", platform: "macos")
        XCTAssertThrowsError(try b.engine.approve(memberID: a.id)) { XCTAssertEqual(($0 as? SyncError)?.code, "not_a_member") }
        XCTAssertThrowsError(try a.engine.approve(memberID: "nobody")) { XCTAssertEqual(($0 as? SyncError)?.code, "unknown_member") }
        XCTAssertFalse(b.engine.status().joined)

        // Rejecting a join request revokes it without a new key.
        let key = a.data.sync?.currentKeyID
        try a.engine.remove(memberID: b.id)
        XCTAssertEqual(a.data.sync?.currentKeyID, key)
        XCTAssertEqual(a.engine.pendingMembers().count, 0)

        try a.engine.leave()
        XCTAssertNil(a.data.sync)
        XCTAssertFalse(a.engine.status().configured)
        XCTAssertTrue(SyncFolder.isInitialized(folder))
        XCTAssertThrowsError(try a.engine.leave()) { XCTAssertEqual(($0 as? SyncError)?.code, "not_configured") }
    }

    func testOldVaultWithoutSyncDecodes() throws {
        let old = #"{"version":1,"entries":[{"id":"github","name":"GitHub","plugin":"login","values":{"password":"x"},"passkeys":{},"created":"2027-01-01T00:00:00Z"}],"agentKeys":[]}"#
        let decoded = try JSONDecoder.vault.decode(VaultData.self, from: Data(old.utf8))
        XCTAssertNil(decoded.sync)
        let uid = try XCTUnwrap(decoded.entries.first?.uid)
        XCTAssertEqual(Base64URL.decode(uid)?.count, 12)
        let again = try JSONDecoder.vault.decode(VaultData.self, from: JSONEncoder.vault.encode(decoded))
        XCTAssertEqual(again, decoded)
    }
}
