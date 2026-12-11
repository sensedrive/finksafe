import Crypto
import XCTest
@testable import FinksafeCore

final class DeviceAuthTests: XCTestCase {
    func testVerify() {
        let key = P256.Signing.PrivateKey()
        let publicKey = key.publicKey.rawRepresentation.base64EncodedString()
        let message = Data((DeviceAuth.callPrefix + #"{"device":"abc","challenge":"x","action":"status","params":{}}"#).utf8)
        let signature = Base64URL.encode(try! key.signature(for: message).derRepresentation)

        XCTAssertTrue(DeviceAuth.verify(signature: signature, message: message, publicKey: publicKey))
        var tampered = message
        tampered[tampered.count - 2] ^= 0x01
        XCTAssertFalse(DeviceAuth.verify(signature: signature, message: tampered, publicKey: publicKey))
        let other = P256.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        XCTAssertFalse(DeviceAuth.verify(signature: signature, message: message, publicKey: other))
        for garbage in ["", "AAAA", "not base64!", Base64URL.encode(Data(repeating: 0x30, count: 70))] {
            XCTAssertFalse(DeviceAuth.verify(signature: garbage, message: message, publicKey: publicKey), garbage)
        }
        // Raw r||s is no DER signature.
        let raw = Base64URL.encode(try! key.signature(for: message).rawRepresentation)
        XCTAssertFalse(DeviceAuth.verify(signature: raw, message: message, publicKey: publicKey))
        XCTAssertFalse(DeviceAuth.verify(signature: signature, message: message, publicKey: "garbage"))
    }

    func testNormalizePublicKey() {
        let key = P256.Signing.PrivateKey().publicKey
        let raw = key.rawRepresentation.base64EncodedString()
        XCTAssertEqual(DeviceAuth.normalizePublicKey(raw), raw)
        XCTAssertEqual(DeviceAuth.normalizePublicKey(key.x963Representation.base64EncodedString()), raw)

        var offCurve = key.rawRepresentation
        offCurve[63] ^= 0x01
        XCTAssertNil(DeviceAuth.normalizePublicKey(offCurve.base64EncodedString()))
        var badPrefix = key.x963Representation
        badPrefix[0] = 0x05
        XCTAssertNil(DeviceAuth.normalizePublicKey(badPrefix.base64EncodedString()))
        for length in [0, 32, 63, 66, 91] {
            XCTAssertNil(DeviceAuth.normalizePublicKey(Data(repeating: 4, count: length).base64EncodedString()), "\(length)")
        }
        XCTAssertNil(DeviceAuth.normalizePublicKey(key.derRepresentation.base64EncodedString()))
        XCTAssertNil(DeviceAuth.normalizePublicKey("%%%"))
    }
}

final class APNsTests: XCTestCase {
    private let key = P256.Signing.PrivateKey()
    private var settings: APNsSettings { APNsSettings(teamID: "VFXBBQ3LQC", keyID: "ABC123DEFG", privateKey: key.pemRepresentation) }

    func testSettingsValidation() {
        XCTAssertNil(settings.validationError())
        XCTAssertEqual(settings.topic, "de.finksmart.finksafe.ios")
        var crlf = settings
        crlf.privateKey = key.pemRepresentation.replacingOccurrences(of: "\n", with: "\r\n") + "\r\n"
        XCTAssertNil(crlf.validationError())

        for team in ["", "vfxbbq3lqc", "VFXBBQ3LQ", "VFXBBQ3LQCX", "VFXBBQ3LQ-"] {
            var s = settings
            s.teamID = team
            XCTAssertEqual(s.validationError(), "invalid_team_id", team)
        }
        for keyID in ["", "abc123defg", "ABC123DEF"] {
            var s = settings
            s.keyID = keyID
            XCTAssertEqual(s.validationError(), "invalid_key_id", keyID)
        }
        for pem in ["", "garbage", Curve25519.Signing.PrivateKey().rawRepresentation.base64EncodedString()] {
            var s = settings
            s.privateKey = pem
            XCTAssertEqual(s.validationError(), "invalid_apns_key", pem)
        }
        for topic in ["", "finksafe", "de..finksafe", "de.finksafe.", "de.fink safe", "de/finksafe"] {
            var s = settings
            s.topic = topic
            XCTAssertEqual(s.validationError(), "invalid_topic", topic)
        }
    }

    func testHost() {
        XCTAssertEqual(APNs.host(environment: "sandbox"), "api.sandbox.push.apple.com")
        XCTAssertEqual(APNs.host(environment: "production"), "api.push.apple.com")
    }

    func testToken() throws {
        let token = try APNs.token(settings: settings, issuedAt: Date(timeIntervalSince1970: 1_800_000_000.7))
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        XCTAssertEqual(parts.count, 3)
        let header = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(Base64URL.decode(parts[0]))) as? [String: Any])
        XCTAssertEqual(header as NSDictionary, ["alg": "ES256", "kid": "ABC123DEFG"])
        let claims = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(Base64URL.decode(parts[1]))) as? [String: Any])
        XCTAssertEqual(claims as NSDictionary, ["iss": "VFXBBQ3LQC", "iat": 1_800_000_000])
        XCTAssertFalse(String(decoding: try XCTUnwrap(Base64URL.decode(parts[1])), as: UTF8.self).contains("."), "iat is an integer")

        let signature = try P256.Signing.ECDSASignature(rawRepresentation: XCTUnwrap(Base64URL.decode(parts[2])))
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: Data((parts[0] + "." + parts[1]).utf8)))
        XCTAssertFalse(token.contains("="))

        var broken = settings
        broken.privateKey = "garbage"
        XCTAssertThrowsError(try APNs.token(settings: broken, issuedAt: Date()))
    }

    func testPayloads() throws {
        func decode(_ data: Data) throws -> NSDictionary { try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? NSDictionary) }

        let plural = try decode(APNs.requestPayload(requestID: "req1", agent: "Claude Code", entryCount: 3, minutes: 15))
        XCTAssertEqual(plural, [
            "aps": [
                "alert": ["title": "Finksafe: Freigabe angefragt", "body": "Claude Code möchte 3 Einträge für 15 Minuten."],
                "sound": "default",
                "category": "ACCESS_REQUEST",
                "interruption-level": "time-sensitive",
                "thread-id": "finksafe-requests",
            ],
            "request_id": "req1",
        ] as NSDictionary)
        let single = try decode(APNs.requestPayload(requestID: "req2", agent: "Codex", entryCount: 1, minutes: 60))
        XCTAssertEqual(((single["aps"] as? NSDictionary)?["alert"] as? NSDictionary)?["body"] as? String,
                       "Codex möchte 1 Eintrag für 60 Minuten.")

        let test = try decode(APNs.testPayload())
        let aps = try XCTUnwrap(test["aps"] as? NSDictionary)
        XCTAssertEqual(aps["alert"] as? NSDictionary, ["title": "Finksafe: Testnachricht", "body": "Push-Nachrichten kommen an."])
        XCTAssertNil(aps["category"])
        XCTAssertNil(test["request_id"])
    }
}

final class RemoteDeviceSettingsTests: XCTestCase {
    private func settings() -> RemoteSettings {
        RemoteSettings(host: "mac.tail1234.ts.net", port: 47124, credentials: [])
    }

    func testValidationChecksHostAndPortOnly() {
        XCTAssertNil(settings().validationError())
        var bad = settings()
        bad.port = 0
        XCTAssertEqual(bad.validationError(), "invalid_port")
        bad = settings()
        bad.host = "mac"
        XCTAssertEqual(bad.validationError(), "invalid_host")
    }

    /// Vaults written before #19 carry ntfyServer, ntfyTopic and ntfyToken: they load, and the next save drops them (ADR 0011).
    func testOldVaultWithNtfyLoadsAndDropsItOnSave() throws {
        let old = #"{"version":1,"entries":[],"agentKeys":[],"remote":{"host":"mac.ts.net","port":47124,"ntfyServer":"https://ntfy.sh","ntfyTopic":"finksafe-abcdefgh","ntfyToken":"tk_old","credentials":[]}}"#
        let decoded = try JSONDecoder.vault.decode(VaultData.self, from: Data(old.utf8))
        XCTAssertEqual(decoded.remote, RemoteSettings(host: "mac.ts.net", port: 47124, credentials: []))
        XCTAssertEqual(decoded.remote?.devices, [])
        XCTAssertNil(decoded.remote?.apns)

        let saved = try JSONEncoder.vault.encode(decoded)
        let text = String(decoding: saved, as: UTF8.self)
        for key in ["ntfyServer", "ntfyTopic", "ntfyToken", "tk_old", "finksafe-abcdefgh"] {
            XCTAssertFalse(text.contains(key), key)
        }
        XCTAssertEqual(try JSONDecoder.vault.decode(VaultData.self, from: saved), decoded)
    }

    func testNewSettingsRoundTrip() throws {
        var data = VaultData()
        var remote = settings()
        remote.devices = [RemoteDevice(id: RemoteDevice.newID(), name: "iPhone 17 Pro", deviceKey: "AAAA", approvalKey: "BBBB",
                                       apnsToken: String(repeating: "ab", count: 32), apnsEnvironment: "sandbox",
                                       created: Date(timeIntervalSince1970: 1_800_000_000),
                                       lastSeen: Date(timeIntervalSince1970: 1_800_000_100))]
        remote.apns = APNsSettings(teamID: "VFXBBQ3LQC", keyID: "ABC123DEFG", privateKey: "pem")
        data.remote = remote
        XCTAssertEqual(try JSONDecoder.vault.decode(VaultData.self, from: JSONEncoder.vault.encode(data)), data)
    }

    func testDeviceFieldRules() {
        XCTAssertEqual(Base64URL.decode(RemoteDevice.newID())?.count, 12)
        XCTAssertTrue(RemoteDevice.isValidName("iPhone 17 Pro"))
        XCTAssertTrue(RemoteDevice.isValidName(String(repeating: "ä", count: 40)))
        for name in ["", "   ", String(repeating: "a", count: 41), "a\nb", "a\u{7}"] {
            XCTAssertFalse(RemoteDevice.isValidName(name), name)
        }
        XCTAssertTrue(RemoteDevice.isValidAPNsToken(String(repeating: "0f", count: 32)))
        XCTAssertTrue(RemoteDevice.isValidAPNsToken(String(repeating: "a", count: 200)))
        for token in ["", String(repeating: "a", count: 63), String(repeating: "a", count: 201), String(repeating: "A", count: 64),
                      String(repeating: "g", count: 64)] {
            XCTAssertFalse(RemoteDevice.isValidAPNsToken(token), token)
        }
        XCTAssertTrue(RemoteDevice.isValidEnvironment("sandbox"))
        XCTAssertTrue(RemoteDevice.isValidEnvironment("production"))
        XCTAssertFalse(RemoteDevice.isValidEnvironment("development"))
    }
}

final class DeskDeviceTests: XCTestCase {
    func testPairingSingleUseAndExpiry() {
        let clock = ManualClock()
        let desk = ApprovalDesk(clock: clock)
        XCTAssertFalse(desk.consumePairing(""))

        let first = desk.openPairing()
        XCTAssertEqual(first.expiresIn, 600)
        let second = desk.openPairing()
        XCTAssertNotEqual(first.token, second.token)
        XCTAssertFalse(desk.consumePairing(first.token), "replaced")
        XCTAssertFalse(desk.consumePairing("wrong"))
        XCTAssertTrue(desk.consumePairing(second.token))
        XCTAssertFalse(desk.consumePairing(second.token), "single use")

        let third = desk.openPairing()
        clock.advance(by: 599.9)
        let fourth = desk.openPairing()
        clock.advance(by: 599.9)
        XCTAssertTrue(desk.consumePairing(fourth.token))
        XCTAssertFalse(desk.consumePairing(third.token))

        let fifth = desk.openPairing()
        clock.advance(by: 600)
        XCTAssertFalse(desk.consumePairing(fifth.token), "expired")
    }

    func testDeviceChallenges() {
        let clock = ManualClock()
        let desk = ApprovalDesk(clock: clock)

        let challenge = desk.deviceChallenge(for: "dev1")
        XCTAssertEqual(Base64URL.decode(challenge)?.count, 32)
        XCTAssertFalse(desk.takeDeviceChallenge(challenge, device: "dev2"), "bound to device")
        XCTAssertTrue(desk.takeDeviceChallenge(challenge, device: "dev1"))
        XCTAssertFalse(desk.takeDeviceChallenge(challenge, device: "dev1"), "single use")
        XCTAssertFalse(desk.takeDeviceChallenge("", device: "dev1"))

        let a = desk.deviceChallenge(for: "dev1")
        let b = desk.deviceChallenge(for: "dev1")
        clock.advance(by: 119.9)
        XCTAssertTrue(desk.takeDeviceChallenge(b, device: "dev1"))
        clock.advance(by: 0.1)
        XCTAssertFalse(desk.takeDeviceChallenge(a, device: "dev1"), "expired after 120 s")

        let opened = (0..<6).map { _ in desk.deviceChallenge(for: "dev1") }
        let other = desk.deviceChallenge(for: "dev2")
        XCTAssertFalse(desk.takeDeviceChallenge(opened[0], device: "dev1"), "oldest dropped beyond 5")
        for challenge in opened.dropFirst() {
            XCTAssertTrue(desk.takeDeviceChallenge(challenge, device: "dev1"))
        }
        XCTAssertTrue(desk.takeDeviceChallenge(other, device: "dev2"))
    }
}
