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

    private func remote() -> RemoteSettings {
        RemoteSettings(host: "mac.ts.net", port: 47124, credentials: [])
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
        var remoteA = remote()
        let phone = iPhone()
        remoteA.devices = [phone]
        remoteA.apns = APNsSettings(teamID: "VFXBBQ3LQC", keyID: "ABC123DEFG", privateKey: "pem")
        let a = try device(remote: remoteA, entries: [entry("github", name: "GitHub", password: "pw-a")])
        let agentKey = try a.vault.createAgentKey(name: "Claude", entries: ["github"]).record
        let b = try device(remote: remote())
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
        XCTAssertEqual(b.data.remote?.host, "mac.ts.net")
        // C has no Fernfreigabe: keeps the records, deletes nothing.
        XCTAssertNil(c.data.remote)
        XCTAssertEqual(c.data.sync?.records["remote_device/\(phone.id)"]?.deleted, false)
        XCTAssertEqual(a.data.remote?.devices.map(\.id), [phone.id])
        XCTAssertNotNil(a.data.remote?.apns)

        // C sets up Fernfreigabe later and takes the synced devices.
        try c.vault.mutate { $0.remote = self.remote() }
        try syncAll([c, a, b])
        XCTAssertEqual(c.data.remote?.devices.map(\.id), [phone.id])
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

    /// Versions before #19 publish their ntfy settings as a record of the kind "ntfy" (ADR 0011).
    func testOldDevicesNtfyRecordIsPassedOnButNotApplied() throws {
        let old = try device(remote: remote(), entries: [entry("github", name: "GitHub", password: "v1")])
        let new = try device(remote: remote())
        try group(old, new)
        try syncAll([old, new])
        let before = new.data.remote

        // The older version writes its ntfy settings into its device file.
        let record = SyncRecord(kind: "ntfy", key: "ntfy", rev: (old.data.sync?.clock ?? 0) + 1, by: old.id, deleted: false,
                                data: .object(["server": .string("https://ntfy.sh"), "topic": .string("finksafe-abcdefgh"),
                                               "token": .string("tk_old")]))
        try old.vault.mutate { data in
            data.sync?.records[record.id] = record
            data.sync?.clock = record.rev
        }
        XCTAssertTrue(try old.sync().written)

        let report = try new.sync()
        XCTAssertEqual(report.unreadable, [])
        XCTAssertNil(new.engine.status().lastError)
        // Not applied: the Fernfreigabe is unchanged.
        XCTAssertEqual(new.data.remote, before)
        // No tombstone, passed on unchanged in the new device's own file.
        XCTAssertEqual(new.data.sync?.records[record.id], record)
        let state = try XCTUnwrap(new.data.sync)
        let own = SyncFolder.readDocument(new.id, in: folder, keys: SyncEngine.vaultKeys(state))
        XCTAssertEqual(own?.records.first { $0.id == record.id }, record)

        // Still the same after more rounds; ordinary changes keep flowing.
        try new.edit("github", password: "v2")
        try syncAll([new, old, new])
        XCTAssertEqual(old.entry("github")?.values["password"], "v2")
        XCTAssertEqual(new.data.sync?.records[record.id], record)
        XCTAssertEqual(old.data.sync?.records[record.id], record)
        XCTAssertEqual(new.data.remote, before)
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

    // MARK: Not-Aus (ADR 0009)

    private func stop(_ device: Device) -> EmergencyStop? { device.data.notaus }

    private func ack(_ device: Device, by other: Device) -> EmergencyAck? { device.data.sync?.emergencyAcks[other.id] }

    func testEmergencyStopSpreadsToAllDevicesAndLiftsTheSameWay() throws {
        let a = try device(entries: [entry("github", name: "GitHub", password: "v1")])
        let b = try device(), c = try device()
        try group(a, b, c)
        try syncAll([a, b, c])

        // A triggers; C is "off" and does not sync.
        let triggered = try a.vault.setEmergency(active: true, via: "cli", deviceName: "fallback")
        XCTAssertTrue(triggered.changed)
        XCTAssertEqual(triggered.state.deviceID, a.id)
        XCTAssertEqual(triggered.state.deviceName, "Mac A")
        XCTAssertEqual(triggered.state.via, "cli")
        XCTAssertFalse(try a.vault.setEmergency(active: true, via: "app", deviceName: "x").changed, "already active: nothing changes")
        XCTAssertNil(try a.sync().emergency, "an own change is no takeover")
        let version = try XCTUnwrap(a.data.sync?.emergencyVersion)

        let reportB = try b.sync()
        XCTAssertEqual(reportB.emergency?.adopted, triggered.state)
        XCTAssertNil(reportB.emergency?.previous)
        XCTAssertEqual(stop(b), triggered.state)
        XCTAssertEqual(ack(b, by: b)?.version, version)
        XCTAssertNil(stop(c))

        // C comes back and takes it over on its first sync.
        let reportC = try c.sync()
        XCTAssertEqual(reportC.emergency?.adopted.active, true)
        XCTAssertEqual(stop(c)?.active, true)
        try syncAll([a, b, c])
        for viewer in [a, b, c] {
            for member in [a, b, c] { XCTAssertEqual(ack(viewer, by: member)?.version, version, "ack of \(member.id) seen") }
        }
        XCTAssertNil(try a.sync().emergency)
        XCTAssertFalse(try a.sync().written, "acks settle")

        // B lifts: a higher version of the same record, everywhere.
        let lifted = try b.vault.setEmergency(active: false, via: "app", deviceName: "x")
        XCTAssertTrue(lifted.changed)
        try b.sync()
        let liftVersion = try XCTUnwrap(b.data.sync?.emergencyVersion)
        XCTAssertGreaterThan(liftVersion, version)
        let reportA = try a.sync()
        XCTAssertEqual(reportA.emergency?.previous?.active, true)
        XCTAssertEqual(reportA.emergency?.adopted.active, false)
        try syncAll([c, a, b])
        for viewer in [a, b, c] {
            XCTAssertEqual(stop(viewer)?.active, false)
            XCTAssertEqual(stop(viewer)?.deviceID, b.id)
            for member in [a, b, c] { XCTAssertEqual(ack(viewer, by: member)?.version, liftVersion) }
        }
    }

    func testEmergencyInstancesShowWhoConfirmed() throws {
        let a = try device(), b = try device(), c = try device()
        try group(a, b, c)
        try a.vault.setEmergency(active: true, via: "app", deviceName: "x")
        try syncAll([a, b])
        func instances(_ device: Device) -> [String: EmergencyInstance] {
            Dictionary(uniqueKeysWithValues: device.engine.status().emergencyInstances(stop: device.data.notaus, state: device.data.sync)
                .map { ($0.id, $0) })
        }
        var seen = instances(a)
        XCTAssertEqual(Set(seen.keys), [a.id, b.id, c.id])
        XCTAssertTrue(seen[a.id]!.confirmed && seen[a.id]!.isSelf)
        XCTAssertTrue(seen[b.id]!.confirmed)
        XCTAssertFalse(seen[c.id]!.confirmed, "C has not synced since: noch nicht erreicht")
        XCTAssertEqual(seen[c.id]?.platform, "linux")
        _ = try b.engine.sync(origin: "https://b.ts.net:47124")
        try syncAll([c, a], rounds: 1)
        seen = instances(a)
        XCTAssertTrue(seen[c.id]!.confirmed)
        XCTAssertEqual(seen[b.id]?.origin, "https://b.ts.net:47124")

        // Lifted on A, not synced yet: only A holds it.
        try a.vault.setEmergency(active: false, via: "app", deviceName: "x")
        seen = instances(a)
        XCTAssertTrue(seen[a.id]!.confirmed)
        XCTAssertFalse(seen[b.id]!.confirmed)
        try a.engine.remove(memberID: c.id)
        try syncAll([a, b])
        seen = instances(a)
        XCTAssertEqual(Set(seen.keys), [a.id, b.id], "removed devices do not count")
        XCTAssertTrue(seen[b.id]!.confirmed)
    }

    func testNewDeviceTakesOverEmergencyStop() throws {
        let a = try device(), b = try device()
        try a.engine.create(folder: folder, deviceName: "Mac A", platform: "macos", origin: nil)
        try a.vault.setEmergency(active: true, via: "app", deviceName: "x")
        try a.sync()
        _ = try b.engine.requestJoin(folder: folder, deviceName: "Linux B", platform: "linux")
        try a.engine.approve(memberID: b.id)
        XCTAssertEqual(try b.sync().emergency?.adopted.active, true)
        XCTAssertEqual(stop(b)?.deviceID, a.id)
    }

    func testEmergencyStopTieMeansActive() throws {
        let active = SyncRecord(kind: "notaus", key: "verbund", rev: 7, by: "aaa", deleted: false,
                                data: .object(["active": .bool(true)]))
        let inactive = SyncRecord(kind: "notaus", key: "verbund", rev: 7, by: "zzz", deleted: false,
                                  data: .object(["active": .bool(false)]))
        XCTAssertEqual(SyncMerge.winners([[active], [inactive]])["notaus/verbund"], active)
        XCTAssertEqual(SyncMerge.winners([[inactive], [active]])["notaus/verbund"], active)
        let newer = SyncRecord(kind: "notaus", key: "verbund", rev: 8, by: "aaa", deleted: false, data: .object(["active": .bool(false)]))
        XCTAssertEqual(SyncMerge.winners([[active], [newer]])["notaus/verbund"], newer)
        // Other kinds keep the writer tie-break.
        let x = SyncRecord(kind: "entry", key: "k", rev: 7, by: "aaa", deleted: false, data: .object(["active": .bool(true)]))
        let y = SyncRecord(kind: "entry", key: "k", rev: 7, by: "zzz", deleted: false, data: .object(["active": .bool(false)]))
        XCTAssertEqual(SyncMerge.winners([[x], [y]])["entry/k"], y)

        // Through the engine: A lifts while B (same Lamport clock) triggers again.
        let a = try device(), b = try device()
        try group(a, b)
        try syncAll([a, b])
        try a.vault.setEmergency(active: true, via: "app", deviceName: "x")
        try syncAll([a, b])
        try a.vault.setEmergency(active: false, via: "app", deviceName: "x")
        try b.vault.mutate { data in data.notaus?.time = Date(timeIntervalSince1970: 1_900_000_000) }
        try a.sync()
        try b.sync()
        XCTAssertEqual(a.data.sync?.emergencyVersion, b.data.sync?.emergencyVersion)
        try syncAll([a, b])
        XCTAssertEqual(stop(a)?.active, true)
        XCTAssertEqual(stop(b)?.active, true)
    }

    func testRemovedDeviceCannotChangeEmergencyStop() throws {
        let a = try device(), b = try device(), c = try device()
        try group(a, b, c)
        try a.vault.setEmergency(active: true, via: "app", deviceName: "x")
        try syncAll([a, b, c])
        XCTAssertEqual(stop(c)?.active, true)

        try a.engine.remove(memberID: c.id)
        try c.vault.setEmergency(active: false, via: "cli", deviceName: "x")
        try c.sync()
        try syncAll([a, b])
        XCTAssertEqual(stop(a)?.active, true)
        XCTAssertEqual(stop(b)?.active, true)
        XCTAssertNil(a.data.sync?.emergencyAcks[c.id].flatMap { $0.version > (a.data.sync?.emergencyVersion ?? 0) ? $0 : nil })
    }

    // MARK: Not-Aus, direct way (ADR 0010)

    func testDirectEmergencyMessageReachesDevicesWithoutTheFolder() throws {
        let a = try device(), b = try device()
        try group(a, b)
        try syncAll([a, b])

        try a.vault.setEmergency(active: true, via: "iphone", deviceName: "x")
        let message = try XCTUnwrap(a.engine.emergencyMessage(), "a joined device seals its state")
        let version = try XCTUnwrap(a.data.sync?.emergencyVersion, "sending gives the local change its version")
        XCTAssertEqual(ack(a, by: a)?.version, version)
        XCTAssertNil(message["record"], "the record travels sealed only")
        XCTAssertNil(String(data: message.data(), encoding: .utf8)?.range(of: "iphone"))

        // B takes it over without reading the folder, acknowledges, and the next sync is no second takeover.
        let receipt = try XCTUnwrap(b.engine.receiveEmergency(message))
        XCTAssertEqual(receipt.deviceID, b.id)
        XCTAssertEqual(receipt.version, version)
        XCTAssertEqual(receipt.change?.adopted, stop(a))
        XCTAssertTrue(receipt.tookOver, "taken over: the acknowledgement must go to the folder")
        XCTAssertEqual(stop(b)?.active, true)
        XCTAssertEqual(ack(b, by: b)?.version, version)
        let again = try XCTUnwrap(b.engine.receiveEmergency(message))
        XCTAssertNil(again.change, "the same message again changes nothing")
        XCTAssertFalse(again.tookOver, "and starts no sync run")
        XCTAssertNil(try b.sync().emergency)
        try a.sync()
        XCTAssertEqual(ack(a, by: b)?.version, version)

        // Lifted on A: the newer message wins, a replayed older one loses by version.
        try a.vault.setEmergency(active: false, via: "iphone", deviceName: "x")
        let lift = try XCTUnwrap(a.engine.emergencyMessage())
        XCTAssertEqual(try XCTUnwrap(b.engine.receiveEmergency(lift)).change?.adopted.active, false)
        let replay = try XCTUnwrap(b.engine.receiveEmergency(message))
        XCTAssertNil(replay.change)
        XCTAssertFalse(replay.tookOver)
        XCTAssertGreaterThan(replay.version, version)
        XCTAssertEqual(stop(b)?.active, false)
    }

    func testDirectEmergencyMessageNeedsAVaultKeyOfTheVerbund() throws {
        let a = try device(), b = try device(), c = try device()
        try group(a, b, c)
        try syncAll([a, b, c])
        try a.vault.setEmergency(active: true, via: "app", deviceName: "x")
        let message = try XCTUnwrap(a.engine.emergencyMessage())

        // A device of another Verbund (its own vault key) cannot open it.
        let stranger = try device()
        let otherFolder = folder.appendingPathComponent("other")
        try FileManager.default.createDirectory(at: otherFolder, withIntermediateDirectories: true)
        try stranger.engine.create(folder: otherFolder, deviceName: "Fremd", platform: "linux", origin: nil)
        XCTAssertNil(stranger.engine.receiveEmergency(message))
        XCTAssertNil(stop(stranger))
        let lone = try device()
        XCTAssertNil(lone.engine.receiveEmergency(message), "no Verbund, no key")

        // Tampered or garbage.
        guard case .object(var object) = message, case .string(let box)? = object["box"] else { return XCTFail("shape") }
        var bytes = Array(Data(base64Encoded: box)!)
        bytes[bytes.count / 2] ^= 1
        object["box"] = .string(Data(bytes).base64EncodedString())
        XCTAssertNil(b.engine.receiveEmergency(.object(object)))
        XCTAssertNil(b.engine.receiveEmergency(.object(["key_id": .string("x"), "box": .string("AAAA")])))
        XCTAssertNil(stop(b))

        // A removed device still holds the old key, but that key no longer counts.
        try syncAll([a, b, c])
        try a.engine.remove(memberID: c.id)
        try syncAll([a, b])
        try c.vault.setEmergency(active: false, via: "cli", deviceName: "x")
        let forged = try XCTUnwrap(c.engine.emergencyMessage())
        XCTAssertNil(b.engine.receiveEmergency(forged))
        XCTAssertEqual(stop(b)?.active, true)
    }

    func testDirectAcknowledgementsCountAsConfirmed() throws {
        let a = try device(), b = try device()
        try group(a, b)
        try syncAll([a, b])
        try a.vault.setEmergency(active: true, via: "app", deviceName: "x")
        _ = try XCTUnwrap(a.engine.emergencyMessage())
        let version = try XCTUnwrap(a.data.sync?.emergencyVersion)
        func confirmed(_ direct: [String: EmergencyAck]) -> Bool? {
            a.engine.status().emergencyInstances(stop: a.data.notaus, state: a.data.sync, direct: direct).first { $0.id == b.id }?.confirmed
        }
        XCTAssertEqual(confirmed([:]), false)
        XCTAssertEqual(confirmed([b.id: EmergencyAck(version: version - 1, time: Date())]), false, "an older version is no confirmation")
        XCTAssertEqual(confirmed([b.id: EmergencyAck(version: version, time: Date())]), true)
    }

    func testEmergencyStopWithoutSyncAndOldVault() throws {
        let vault = Vault(store: MemoryStore())
        XCTAssertFalse(vault.emergencyActive)
        let result = try vault.setEmergency(active: true, via: "cli", deviceName: "server-1")
        XCTAssertEqual(result.state.deviceName, "server-1")
        XCTAssertEqual(result.state.deviceID, "")
        XCTAssertTrue(vault.emergencyActive)
        let reloaded = try JSONDecoder.vault.decode(VaultData.self, from: JSONEncoder.vault.encode(vault.snapshot()))
        XCTAssertEqual(reloaded.notaus, result.state)
        XCTAssertThrowsError(try vault.setEmergency(active: true, via: "mcp", deviceName: "x"))
    }
}
