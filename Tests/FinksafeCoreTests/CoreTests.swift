import Crypto
import FinksafeCore
import XCTest

final class GrantTests: XCTestCase {
    func testStartsLockedAndCapsAtSixtyMinutes() {
        let clock = ManualClock()
        let grants = GrantController(clock: clock)
        XCTAssertEqual(grants.access("a"), .denied(.locked))
        grants.grant(entries: nil, duration: 7_200, source: "Touch ID")
        clock.advance(by: 3_599.9)
        XCTAssertNotEqual(grants.access("a"), .denied(.locked))
        clock.advance(by: 0.2)
        XCTAssertEqual(grants.access("a"), .denied(.expired))
    }

    func testGrantCoversOnlySelectedEntries() {
        let grants = GrantController(clock: ManualClock())
        grants.grant(entries: ["a"], duration: 60, source: "Touch ID")
        XCTAssertNotEqual(grants.access("a"), .denied(.locked))
        XCTAssertEqual(grants.access("b"), .denied(.locked))
    }

    func testChecksDoNotExtendAndSleepDoesNotPause() {
        let clock = ManualClock()
        let grants = GrantController(clock: clock)
        grants.grant(entries: ["a"], duration: 3_600, source: "Touch ID")
        for _ in 0..<59 {
            clock.advance(by: 60)
            _ = grants.access("a")
        }
        clock.advance(by: 60)
        XCTAssertEqual(grants.access("a"), .denied(.expired))
        grants.grant(entries: ["a"], duration: 3_600, source: "Touch ID")
        clock.advance(by: 8 * 3_600) // e.g. the Mac slept
        XCTAssertEqual(grants.access("a"), .denied(.expired))
    }

    func testLockEndsAllGrantsAndInvalidDurationsGrantNothing() {
        let grants = GrantController(clock: ManualClock())
        grants.grant(entries: ["a"], duration: 60, source: "x")
        grants.grant(entries: nil, duration: 60, source: "y")
        grants.lock()
        XCTAssertEqual(grants.access("a"), .denied(.locked))
        XCTAssertTrue(grants.active().isEmpty)
        for duration in [0, -1, Double.nan, Double.infinity] {
            XCTAssertNil(grants.grant(entries: nil, duration: duration, source: "x"))
        }
    }

    func testOverlappingGrantKeepsEntryCovered() {
        let clock = ManualClock()
        let grants = GrantController(clock: clock)
        grants.grant(entries: ["a"], duration: 10, source: "x")
        grants.grant(entries: nil, duration: 100, source: "y")
        clock.advance(by: 20)
        XCTAssertNotEqual(grants.access("a"), .denied(.expired))
    }

    func testLockCancelsRunningWork() async {
        let grants = GrantController(clock: ManualClock())
        grants.grant(entries: ["a"], duration: 60, source: "x")
        let entered = expectation(description: "entered")
        let cancelled = expectation(description: "cancelled")
        let running = Task {
            await grants.run(entry: "a") { () -> Int in
                entered.fulfill()
                do { try await Task.sleep(nanoseconds: 30_000_000_000) } catch { cancelled.fulfill() }
                return 1
            }
        }
        await fulfillment(of: [entered], timeout: 2)
        grants.lock()
        guard case .denied(.locked) = await running.value else { return XCTFail("expected locked") }
        await fulfillment(of: [cancelled], timeout: 2)
    }

    func testExpiryWithoutTickStillDiscardsLateResult() async {
        let clock = ManualClock()
        let grants = GrantController(clock: clock)
        grants.grant(entries: ["a"], duration: 60, source: "x")
        let outcome = await grants.run(entry: "a") { () -> Int in
            clock.advance(by: 61)
            return 1
        }
        guard case .denied(.expired) = outcome else { return XCTFail("expected expired") }
    }

    func testUncooperativeWorkCannotDeliverLate() async {
        let grants = GrantController(clock: ManualClock())
        grants.grant(entries: ["a"], duration: 60, source: "x")
        let started = Date()
        let running = Task {
            await grants.run(entry: "a") { () -> Int in
                await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                    DispatchQueue.global().asyncAfter(deadline: .now() + 2) { continuation.resume() }
                }
                return 1
            }
        }
        try? await Task.sleep(nanoseconds: 100_000_000)
        grants.lock()
        guard case .denied(.locked) = await running.value else { return XCTFail("expected locked") }
        XCTAssertLessThan(Date().timeIntervalSince(started), 1.5)
    }

    func testEmergencyStopEndsRunningWorkWithItsOwnReason() async {
        let grants = GrantController(clock: ManualClock())
        grants.grant(entries: nil, duration: 60, source: "x")
        let running = Task {
            await grants.run(entry: "a") { () -> Int in
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                return 1
            }
        }
        try? await Task.sleep(nanoseconds: 100_000_000)
        grants.lock(reason: .emergencyStop)
        guard case .denied(.emergencyStop) = await running.value else { return XCTFail("expected emergency_stop") }
        XCTAssertEqual(DenyReason.emergencyStop.rawValue, "emergency_stop")
        XCTAssertEqual(grants.access("a"), .denied(.emergencyStop))
        grants.lock()
        XCTAssertEqual(grants.access("a"), .denied(.locked), "after lifting: locked as after a restart")
    }
}

final class TOTPTests: XCTestCase {
    /// RFC 6238 appendix B.
    func testRFCVectors() {
        let sha1 = TOTP(secret: Data("12345678901234567890".utf8), digits: 8)!
        let sha256 = TOTP(secret: Data("12345678901234567890123456789012".utf8), digits: 8, algorithm: .sha256)!
        let seed512: String = String(repeating: "1234567890", count: 6) + "1234"
        let sha512 = TOTP(secret: Data(seed512.utf8), digits: 8, algorithm: .sha512)!
        XCTAssertEqual(sha1.code(at: Date(timeIntervalSince1970: 59)), "94287082")
        XCTAssertEqual(sha1.code(at: Date(timeIntervalSince1970: 1_111_111_109)), "07081804")
        XCTAssertEqual(sha1.code(at: Date(timeIntervalSince1970: 1_234_567_890)), "89005924")
        XCTAssertEqual(sha256.code(at: Date(timeIntervalSince1970: 59)), "46119246")
        XCTAssertEqual(sha512.code(at: Date(timeIntervalSince1970: 59)), "90693936")
    }

    func testParsesOtpauthAndBase32() {
        let uri = TOTP.parse("otpauth://totp/Site:bot?secret=JBSWY3DPEHPK3PXP&issuer=Site&digits=6&period=30")
        let plain = TOTP.parse("jbsw y3dp ehpk 3pxp")
        XCTAssertNotNil(uri)
        XCTAssertEqual(uri, plain)
        XCTAssertEqual(plain?.code(at: Date(timeIntervalSince1970: 1_700_000_000)), "324550")
        XCTAssertEqual(TOTP.parse(plain!.uri), plain)
        XCTAssertNil(TOTP.parse("not base32 !"))
        XCTAssertNil(TOTP.parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"))
    }
}

final class PasskeyTests: XCTestCase {
    func testCreatedPasskeySignsVerifiableAssertion() throws {
        let created = try Passkeys.create(
            options: .object(["challenge": .string("cmVnaXN0ZXI"), "rp": .object(["id": .string("example.com")]), "user": .object(["id": .string("dXNlcg")])]),
            origin: "https://example.com", defaultRPID: "example.com"
        )
        XCTAssertEqual(created.passkey.rpID, "example.com")
        let assertion = try Passkeys.assert(
            options: .object(["challenge": .string("bG9naW4"), "rpId": .string("example.com")]),
            passkey: created.passkey, origin: "https://example.com"
        )
        let response = try XCTUnwrap(assertion["response"])
        let authData = try XCTUnwrap(Base64URL.decode(response["authenticatorData"]!.text))
        let clientData = try XCTUnwrap(Base64URL.decode(response["clientDataJSON"]!.text))
        let signature = try P256.Signing.ECDSASignature(derRepresentation: try XCTUnwrap(Base64URL.decode(response["signature"]!.text)))
        let publicKey = try P256.Signing.PrivateKey(rawRepresentation: Data(base64Encoded: created.passkey.privateKey)!).publicKey

        XCTAssertTrue(publicKey.isValidSignature(signature, for: authData + Data(SHA256.hash(data: clientData))))
        XCTAssertEqual(authData.prefix(32), Data(SHA256.hash(data: Data("example.com".utf8))))
        XCTAssertEqual(authData[32] & 0x01, 0x01, "user present")
        let client = try XCTUnwrap(JSON(data: clientData))
        XCTAssertEqual(client["type"], .string("webauthn.get"))
        XCTAssertEqual(client["challenge"], .string("bG9naW4"))
        XCTAssertEqual(client["origin"], .string("https://example.com"))
        XCTAssertEqual(response["userHandle"], .string("dXNlcg"))
    }

    func testRefusesForeignCredentialList() throws {
        let created = try Passkeys.create(options: .object(["challenge": .string("YQ")]), origin: "https://a.example", defaultRPID: "a.example")
        XCTAssertThrowsError(try Passkeys.assert(
            options: .object(["challenge": .string("Yg"), "allowCredentials": .array([.object(["id": .string("b3RoZXI")])])]),
            passkey: created.passkey, origin: "https://a.example"
        ))
    }
}

final class TemplateAndRoutingTests: XCTestCase {
    func testTemplates() throws {
        let values: [String: JSON] = ["user": .string("bot"), "obj": .object(["a": .number(1)])]
        XCTAssertEqual(try Template.render("{user}:{{x}}") { values[$0]!.text }, "bot:{x}")
        XCTAssertEqual(try Template.render(json: .object(["k": .string("{obj}"), "s": .string("hi {user}")])) { values[$0]! },
                       .object(["k": .object(["a": .number(1)]), "s": .string("hi bot")]))
        XCTAssertThrowsError(try Template.render("{unclosed") { _ in "" })
    }

    func testPathValidationAndGlobs() {
        for path in ["/api/pages", "/api/pages/64f0", "/zones/example.com/rrsets/@/A", "/", "/api/0/projects/org/app/issues/"] {
            XCTAssertTrue(Routing.isValidPath(path), path)
        }
        for path in ["api", "//evil.example/x", "/../x", "/a/./b", "/a?b=1", "/a#b", "/a b", "/%2e%2e", "/a//", "//", "/a//b/", "/../", "/a\r\nb"] {
            XCTAssertFalse(Routing.isValidPath(path), path)
        }
        XCTAssertTrue(Routing.matches(glob: "/api/**", path: "/api/pages/1"))
        XCTAssertTrue(Routing.matches(glob: "/api/**", path: "/api"))
        XCTAssertTrue(Routing.matches(glob: "/api/**", path: "/api/pages/"))
        XCTAssertEqual(Routing.url(base: URL(string: "https://sentry.io/api/0")!, path: "/organizations/x/issues/", query: [])?.absoluteString,
                       "https://sentry.io/api/0/organizations/x/issues/")
        XCTAssertFalse(Routing.matches(glob: "/api/**", path: "/admin"))
        XCTAssertTrue(Routing.matches(glob: "/items/*", path: "/items/x"))
        XCTAssertFalse(Routing.matches(glob: "/items/*", path: "/items/x/y"))
        XCTAssertTrue(Routing.matches(glob: "/settings", path: "/settings"))
    }

    func testBaseURLsAndJoining() {
        XCTAssertNotNil(Routing.baseURL("https://cms.example.ch"))
        XCTAssertNotNil(Routing.baseURL("http://localhost:47140"))
        XCTAssertNil(Routing.baseURL("http://cms.example.ch"))
        XCTAssertNil(Routing.baseURL("https://user:pw@cms.example.ch"))
        XCTAssertNil(Routing.baseURL("https://cms.example.ch?x=1"))
        let base = Routing.baseURL("https://api.hetzner.cloud/v1")!
        XCTAssertEqual(Routing.url(base: base, path: "/servers", query: [URLQueryItem(name: "name", value: "a b&c")])?.absoluteString,
                       "https://api.hetzner.cloud/v1/servers?name=a%20b%26c")
    }
}

final class VaultTests: XCTestCase {
    func testAgentKeysStoredAsHashOnly() throws {
        let store = MemoryStore()
        let vault = Vault(store: store)
        let created = try vault.createAgentKey(name: "Buzz", entries: ["a"])
        XCTAssertTrue(created.secret.hasPrefix("fsk_"))
        XCTAssertEqual(vault.verifyAgentKey(created.secret)?.entries, ["a"])
        XCTAssertNil(vault.verifyAgentKey(created.secret + "x"))
        XCTAssertNil(vault.verifyAgentKey("fsk_wrong"))
        XCTAssertNil(try XCTUnwrap(store.raw).range(of: Data(created.secret.utf8)), "plaintext key must not be stored")
        XCTAssertEqual(Vault(store: store).verifyAgentKey(created.secret)?.name, "Buzz", "persists across restarts")
    }

    func testUnreadableVaultRefusesWrites() {
        struct Denied: SecretStore {
            struct Failure: Error {}
            func load() throws -> Data? { throw Failure() }
            func save(_ data: Data) throws { XCTFail("must not overwrite") }
            func remove() throws {}
        }
        let vault = Vault(store: Denied())
        XCTAssertFalse(vault.readable)
        XCTAssertThrowsError(try vault.mutate { $0.entries = [] })
    }
}
