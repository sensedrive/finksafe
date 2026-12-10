import CryptoKit
@testable import FinksafeCore
import XCTest

private let rpID = "mac.tail2ee974.ts.net"
private let origin = "https://mac.tail2ee974.ts.net:47124"

/// Registers a software passkey and returns it with the verified credential.
private func enrolled(signCount: UInt32 = 0) throws -> (passkey: StoredPasskey, credential: RemoteCredential) {
    let challenge = WebAuthn.randomChallenge()
    let created = try Passkeys.create(
        options: .object(["challenge": .string(challenge), "rp": .object(["id": .string(rpID)])]),
        origin: origin, defaultRPID: rpID
    )
    let result = try WebAuthn.verifyRegistration(created.response, challenge: challenge, origin: origin, rpID: rpID)
    let credential = RemoteCredential(
        id: result.id, publicKey: result.publicKey.base64EncodedString(), name: "iPhone", signCount: signCount, created: Date()
    )
    return (created.passkey, credential)
}

/// Assertion like `Passkeys.assert`, with every signed field adjustable.
private func assertion(_ passkey: StoredPasskey, challenge: String, type: String = "webauthn.get", origin: String = origin,
                       rpID: String = rpID, flags: UInt8 = 0x05, counter: UInt32 = 0) throws -> JSON {
    let key = try P256.Signing.PrivateKey(rawRepresentation: XCTUnwrap(Data(base64Encoded: passkey.privateKey)))
    let clientData = Passkeys.clientDataJSON(type: type, challenge: challenge, origin: origin)
    var authData = Data(SHA256.hash(data: Data(rpID.utf8)))
    authData.append(flags)
    authData.append(contentsOf: (0..<4).reversed().map { UInt8((counter >> (UInt32($0) * 8)) & 0xff) })
    let signature = try key.signature(for: authData + Data(SHA256.hash(data: clientData)))
    return .object([
        "id": .string(passkey.credentialID), "rawId": .string(passkey.credentialID), "type": .string("public-key"),
        "response": .object([
            "authenticatorData": .string(Base64URL.encode(authData)),
            "clientDataJSON": .string(Base64URL.encode(clientData)),
            "signature": .string(Base64URL.encode(signature.derRepresentation)),
        ]),
    ])
}

private func replacing(_ json: JSON, response key: String, with value: String) -> JSON {
    guard case .object(var outer) = json, case .object(var inner)? = outer["response"] else { return json }
    inner[key] = .string(value)
    outer["response"] = .object(inner)
    return .object(outer)
}

private func failure(_ body: () throws -> Any) -> String? {
    do {
        _ = try body()
        return nil
    } catch let error as WebAuthn.Failure {
        return error.code
    } catch {
        return "\(error)"
    }
}

final class WebAuthnTests: XCTestCase {
    func testRegistrationAndAssertionRoundTrip() throws {
        let (passkey, credential) = try enrolled()
        XCTAssertEqual(credential.id, passkey.credentialID)
        let raw = try P256.Signing.PrivateKey(rawRepresentation: XCTUnwrap(Data(base64Encoded: passkey.privateKey))).publicKey.rawRepresentation
        XCTAssertEqual(Data(base64Encoded: credential.publicKey), raw)

        let challenge = WebAuthn.randomChallenge()
        XCTAssertEqual(Base64URL.decode(challenge)?.count, 32)
        let response = try Passkeys.assert(
            options: .object(["challenge": .string(challenge), "rpId": .string(rpID)]), passkey: passkey, origin: origin
        )
        let result = try WebAuthn.verifyAssertion(response, challenge: challenge, origin: origin, rpID: rpID, credentials: [credential])
        XCTAssertEqual(result.id, credential.id)
        XCTAssertEqual(result.signCount, 0)
    }

    func testRegistrationRejectsWrongContext() throws {
        let challenge = WebAuthn.randomChallenge()
        let options: JSON = .object(["challenge": .string(challenge), "rp": .object(["id": .string(rpID)])])
        let created = try Passkeys.create(options: options, origin: origin, defaultRPID: rpID).response
        XCTAssertEqual(failure { try WebAuthn.verifyRegistration(created, challenge: WebAuthn.randomChallenge(), origin: origin, rpID: rpID) },
                       "wrong_challenge")
        XCTAssertEqual(failure { try WebAuthn.verifyRegistration(created, challenge: challenge, origin: "https://evil.example", rpID: rpID) },
                       "wrong_origin")
        XCTAssertEqual(failure { try WebAuthn.verifyRegistration(created, challenge: challenge, origin: origin, rpID: "other.ts.net") },
                       "wrong_rp")

        let (passkey, _) = try enrolled()
        let get = try assertion(passkey, challenge: challenge)
        XCTAssertEqual(failure { try WebAuthn.verifyRegistration(get, challenge: challenge, origin: origin, rpID: rpID) }, "wrong_type")
    }

    func testRegistrationRejectsBadAuthenticatorData() throws {
        let challenge = WebAuthn.randomChallenge()
        let created = try Passkeys.create(
            options: .object(["challenge": .string(challenge), "rp": .object(["id": .string(rpID)])]), origin: origin, defaultRPID: rpID
        ).response
        let authData = try XCTUnwrap(Base64URL.decode(XCTUnwrap(created["response"]?["authenticatorData"]).text))

        func registration(_ authData: Data) -> JSON {
            let attestation = CBOR.map([
                (.text("fmt"), .text("none")), (.text("attStmt"), .map([])), (.text("authData"), .bytes(authData)),
            ]).encoded
            return replacing(created, response: "attestationObject", with: Base64URL.encode(attestation))
        }
        func verify(_ json: JSON) -> String? {
            failure { try WebAuthn.verifyRegistration(json, challenge: challenge, origin: origin, rpID: rpID) }
        }

        XCTAssertNil(verify(registration(authData)))
        var noUV = authData
        noUV[32] = 0x41
        XCTAssertEqual(verify(registration(noUV)), "user_not_verified")
        var noUP = authData
        noUP[32] = 0x44
        XCTAssertEqual(verify(registration(noUP)), "user_not_present")
        var noAT = authData
        noAT[32] = 0x05
        XCTAssertEqual(verify(registration(noAT)), "malformed")

        let credentialEnd = 37 + 18 + 32
        func withKey(_ pairs: [(CBOR, CBOR)]) -> JSON { registration(authData.prefix(credentialEnd) + CBOR.map(pairs).encoded) }
        func ec2(_ x: Data, _ y: Data) -> [(CBOR, CBOR)] {
            [(.int(1), .int(2)), (.int(3), .int(-7)), (.int(-1), .int(1)), (.int(-2), .bytes(x)), (.int(-3), .bytes(y))]
        }
        XCTAssertEqual(verify(withKey(ec2(Data(repeating: 1, count: 32), Data(repeating: 2, count: 32)))), "unsupported_key",
                       "point not on the curve")
        let real = P256.Signing.PrivateKey().publicKey.rawRepresentation
        var wrongY = Data(real.suffix(32))
        wrongY[0] ^= 0x01
        XCTAssertEqual(verify(withKey(ec2(Data(real.prefix(32)), wrongY))), "unsupported_key", "valid x, wrong y")
        XCTAssertEqual(verify(withKey(ec2(Data(real.prefix(32)), Data(real.suffix(32)).prefix(31)))), "unsupported_key")
        let cose = authData.suffix(from: credentialEnd)
        XCTAssertEqual(verify(registration(authData.prefix(credentialEnd) + cose.dropLast(3))), "malformed", "truncated key")

        var otherID = authData
        otherID[37 + 18] ^= 0xff
        XCTAssertEqual(verify(registration(otherID)), "malformed", "credential id differs from response id")
        XCTAssertEqual(verify(replacing(created, response: "attestationObject", with: "oWE")), "malformed")
    }

    func testRegistrationRejectsOtherAlgorithms() throws {
        let challenge = WebAuthn.randomChallenge()
        let created = try Passkeys.create(
            options: .object(["challenge": .string(challenge), "rp": .object(["id": .string(rpID)])]), origin: origin, defaultRPID: rpID
        ).response
        let authData = try XCTUnwrap(Base64URL.decode(XCTUnwrap(created["response"]?["authenticatorData"]).text))
        let raw = P256.Signing.PrivateKey().publicKey.rawRepresentation
        let key = CBOR.map([(.int(1), .int(2)), (.int(3), .int(-8)), (.int(-1), .int(1)),
                            (.int(-2), .bytes(raw.prefix(32))), (.int(-3), .bytes(raw.suffix(32)))])
        let attestation = CBOR.map([(.text("authData"), .bytes(authData.prefix(37 + 18 + 32) + key.encoded))]).encoded
        let json = replacing(created, response: "attestationObject", with: Base64URL.encode(attestation))
        XCTAssertEqual(failure { try WebAuthn.verifyRegistration(json, challenge: challenge, origin: origin, rpID: rpID) }, "unsupported_key")
    }

    func testAssertionRejections() throws {
        let (passkey, credential) = try enrolled()
        let challenge = WebAuthn.randomChallenge()
        func verify(_ json: JSON, challenge expected: String = challenge, origin expectedOrigin: String = origin,
                    rpID expectedRP: String = rpID, credentials: [RemoteCredential] = [credential]) -> String? {
            failure { try WebAuthn.verifyAssertion(json, challenge: expected, origin: expectedOrigin, rpID: expectedRP, credentials: credentials) }
        }

        let valid = try assertion(passkey, challenge: challenge)
        XCTAssertNil(verify(valid))
        XCTAssertEqual(verify(valid, challenge: WebAuthn.randomChallenge()), "wrong_challenge")
        XCTAssertEqual(verify(try assertion(passkey, challenge: challenge, origin: "https://evil.example")), "wrong_origin")
        XCTAssertEqual(verify(valid, origin: "https://mac.tail2ee974.ts.net"), "wrong_origin")
        XCTAssertEqual(verify(valid, rpID: "other.ts.net"), "wrong_rp")
        XCTAssertEqual(verify(try assertion(passkey, challenge: challenge, rpID: "other.ts.net")), "wrong_rp")
        XCTAssertEqual(verify(try assertion(passkey, challenge: challenge, type: "webauthn.create")), "wrong_type")
        XCTAssertEqual(verify(try assertion(passkey, challenge: challenge, flags: 0x01)), "user_not_verified")
        XCTAssertEqual(verify(try assertion(passkey, challenge: challenge, flags: 0x04)), "user_not_present")
        XCTAssertEqual(verify(valid, credentials: []), "unknown_credential")
        let (_, stranger) = try enrolled()
        XCTAssertEqual(verify(valid, credentials: [stranger]), "unknown_credential")

        var signature = try XCTUnwrap(Base64URL.decode(XCTUnwrap(valid["response"]?["signature"]).text))
        signature[signature.count - 1] ^= 0x01
        XCTAssertEqual(verify(replacing(valid, response: "signature", with: Base64URL.encode(signature))), "bad_signature")
        let otherSignature = try XCTUnwrap(try assertion(passkey, challenge: WebAuthn.randomChallenge())["response"]?["signature"]).text
        XCTAssertEqual(verify(replacing(valid, response: "signature", with: otherSignature)), "bad_signature")
        let foreignKey = RemoteCredential(id: credential.id, publicKey: stranger.publicKey, name: "x", signCount: 0, created: Date())
        XCTAssertEqual(verify(valid, credentials: [foreignKey]), "bad_signature")
        XCTAssertEqual(verify(replacing(valid, response: "clientDataJSON", with: "bm90IGpzb24")), "malformed")
    }

    func testSignCountMustGrow() throws {
        let (passkey, base) = try enrolled()
        var credential = base
        credential.signCount = 5
        let challenge = WebAuthn.randomChallenge()
        func verify(counter: UInt32) throws -> (id: String, signCount: UInt32) {
            try WebAuthn.verifyAssertion(try assertion(passkey, challenge: challenge, counter: counter),
                                         challenge: challenge, origin: origin, rpID: rpID, credentials: [credential])
        }
        XCTAssertEqual(failure { try verify(counter: 5) }, "replayed_counter")
        XCTAssertEqual(failure { try verify(counter: 0) }, "replayed_counter")
        XCTAssertEqual(try verify(counter: 6).signCount, 6)
        credential.signCount = 0
        XCTAssertEqual(try verify(counter: 0).signCount, 0, "authenticators without counter stay at 0")
        XCTAssertEqual(try verify(counter: 1).signCount, 1)
    }
}

final class ApprovalDeskTests: XCTestCase {
    func testOpenValidatesAndLimitsPending() throws {
        let desk = ApprovalDesk(clock: ManualClock())
        XCTAssertNil(desk.open(entries: [], seconds: 600, reason: "", agent: .null))
        XCTAssertNil(desk.open(entries: ["a"], seconds: 59, reason: "", agent: .null))
        XCTAssertNil(desk.open(entries: ["a"], seconds: 3_601, reason: "", agent: .null))
        XCTAssertNil(desk.open(entries: ["a"], seconds: .nan, reason: "", agent: .null))

        let first = try XCTUnwrap(desk.open(entries: ["b", "a", "b"], seconds: 3_600, reason: " Deploy\u{07}\n bitte ",
                                            agent: .object(["name": .string("Claude")])))
        XCTAssertEqual(first.entries, ["a", "b"])
        XCTAssertEqual(first.reason, "Deploy bitte")
        XCTAssertEqual(first.state, .pending)
        XCTAssertEqual(first.expiresAt - first.createdAt, ApprovalDesk.requestLifetime)
        XCTAssertEqual(Base64URL.decode(first.id)?.count, 16)
        XCTAssertEqual(desk.open(entries: ["a"], seconds: 60, reason: String(repeating: "x", count: 300), agent: .null)?.reason.count, 200)
        let third = try XCTUnwrap(desk.open(entries: ["c"], seconds: 60, reason: "", agent: .null))
        XCTAssertNil(desk.open(entries: ["d"], seconds: 60, reason: "", agent: .null), "maxPending reached")
        XCTAssertEqual(desk.pending().map(\.id).first, first.id)
        XCTAssertEqual(desk.pending().map(\.id).last, third.id)

        XCTAssertNotNil(desk.resolve(first.id, as: .denied))
        XCTAssertNotNil(desk.open(entries: ["d"], seconds: 60, reason: "", agent: .null))
    }

    func testChallengeIsSingleUseAndReplaced() throws {
        let desk = ApprovalDesk(clock: ManualClock())
        let request = try XCTUnwrap(desk.open(entries: ["a"], seconds: 60, reason: "", agent: .null))
        XCTAssertNil(desk.newChallenge(for: "unknown"))
        XCTAssertNil(desk.takeChallenge(for: request.id))
        let old = try XCTUnwrap(desk.newChallenge(for: request.id))
        let current = try XCTUnwrap(desk.newChallenge(for: request.id))
        XCTAssertNotEqual(old, current)
        XCTAssertEqual(desk.takeChallenge(for: request.id), current)
        XCTAssertNil(desk.takeChallenge(for: request.id))

        _ = desk.newChallenge(for: request.id)
        XCTAssertNotNil(desk.resolve(request.id, as: .approved))
        XCTAssertNil(desk.takeChallenge(for: request.id), "resolution clears the challenge")
        XCTAssertNil(desk.newChallenge(for: request.id))
    }

    func testResolveOnlyFromPending() throws {
        let desk = ApprovalDesk(clock: ManualClock())
        let request = try XCTUnwrap(desk.open(entries: ["a"], seconds: 60, reason: "", agent: .null))
        XCTAssertNil(desk.resolve(request.id, as: .expired))
        XCTAssertNil(desk.resolve(request.id, as: .pending))
        XCTAssertEqual(desk.resolve(request.id, as: .approved)?.state, .approved)
        XCTAssertNil(desk.resolve(request.id, as: .denied))
        XCTAssertEqual(desk.request(request.id)?.state, .approved)
        XCTAssertNil(desk.resolve("unknown", as: .approved))
        XCTAssertTrue(desk.pending().isEmpty)
    }

    func testExpiryAndRetention() throws {
        let clock = ManualClock()
        let desk = ApprovalDesk(clock: clock)
        let a = try XCTUnwrap(desk.open(entries: ["a"], seconds: 60, reason: "", agent: .null))
        clock.advance(by: 100)
        let b = try XCTUnwrap(desk.open(entries: ["b"], seconds: 60, reason: "", agent: .null))
        _ = desk.newChallenge(for: a.id)

        clock.advance(by: 199.9)
        XCTAssertTrue(desk.tick().isEmpty)
        clock.advance(by: 0.1)
        let expired = desk.tick()
        XCTAssertEqual(expired.map(\.id), [a.id])
        XCTAssertEqual(expired.first?.state, .expired)
        XCTAssertTrue(desk.tick().isEmpty, "reported once")
        XCTAssertNil(desk.resolve(a.id, as: .approved))
        XCTAssertNil(desk.takeChallenge(for: a.id))
        XCTAssertEqual(desk.pending().map(\.id), [b.id])

        clock.advance(by: 100)
        XCTAssertEqual(desk.request(b.id)?.state, .expired, "expires lazily")
        XCTAssertEqual(desk.tick().map(\.id), [b.id], "lazy expiry still reaches the audit log")

        clock.advance(by: 499.9)
        XCTAssertNotNil(desk.request(a.id))
        clock.advance(by: 0.1)
        XCTAssertNil(desk.request(a.id), "dropped 10 min after expiry")
        XCTAssertNotNil(desk.request(b.id))
        clock.advance(by: 100)
        XCTAssertNil(desk.request(b.id))
    }

    func testWaitReturnsOnResolveAndTimeout() async throws {
        let desk = ApprovalDesk(clock: ManualClock())
        let request = try XCTUnwrap(desk.open(entries: ["a"], seconds: 60, reason: "", agent: .null))
        let unknown = await desk.wait("unknown", timeout: 1)
        XCTAssertNil(unknown)

        let started = ContinuousClock.now
        let timedOut = await desk.wait(request.id, timeout: 0.3)
        XCTAssertEqual(timedOut, .pending)
        XCTAssertGreaterThanOrEqual(ContinuousClock.now - started, .milliseconds(300))

        Task {
            try? await Task.sleep(for: .milliseconds(100))
            _ = desk.resolve(request.id, as: .denied)
        }
        let resolvedStart = ContinuousClock.now
        let resolved = await desk.wait(request.id, timeout: 10)
        XCTAssertEqual(resolved, .denied)
        XCTAssertLessThan(ContinuousClock.now - resolvedStart, .seconds(2))
    }

    func testEnrollmentTokens() throws {
        let clock = ManualClock()
        let desk = ApprovalDesk(clock: clock)
        let first = desk.openEnrollment()
        XCTAssertEqual(first.expiresIn, ApprovalDesk.enrollmentLifetime)
        XCTAssertEqual(Base64URL.decode(first.token)?.count, 16)
        XCTAssertNotNil(desk.enrollmentChallenge(first.token))

        let second = desk.openEnrollment()
        XCTAssertNil(desk.enrollmentChallenge(first.token), "replaced")
        XCTAssertNil(desk.finishEnrollment(first.token))
        XCTAssertNil(desk.finishEnrollment(second.token), "no challenge issued yet")
        XCTAssertNil(desk.enrollmentChallenge("wrong"))
        _ = desk.enrollmentChallenge(second.token)
        let challenge = try XCTUnwrap(desk.enrollmentChallenge(second.token))
        XCTAssertEqual(desk.finishEnrollment(second.token), challenge)
        XCTAssertNil(desk.finishEnrollment(second.token), "consumed")
        XCTAssertNil(desk.enrollmentChallenge(second.token))

        let third = desk.openEnrollment()
        clock.advance(by: 599.9)
        XCTAssertNotNil(desk.enrollmentChallenge(third.token))
        clock.advance(by: 0.1)
        XCTAssertNil(desk.finishEnrollment(third.token), "expired")
        XCTAssertNil(desk.enrollmentChallenge(third.token))
    }
}

final class RemoteSettingsTests: XCTestCase {
    private func settings(host: String = rpID, port: Int = 47124, server: String = RemoteSettings.defaultNtfyServer,
                          topic: String = "finksafe-abcdefgh") -> RemoteSettings {
        RemoteSettings(host: host, port: port, ntfyServer: server, ntfyTopic: topic, ntfyToken: nil, credentials: [])
    }

    func testValidation() {
        XCTAssertNil(settings().validationError())
        XCTAssertNil(settings(host: "localhost").validationError())
        for host in ["", "Mac.ts.net", "mac.ts.net.", "mac", "-mac.ts.net", "mac..ts.net", "mac_1.ts.net", "mäc.ts.net",
                     String(repeating: "a", count: 64) + ".ts.net", "https://mac.ts.net"] {
            XCTAssertEqual(settings(host: host).validationError(), "invalid_host", host)
        }
        XCTAssertEqual(settings(port: 0).validationError(), "invalid_port")
        XCTAssertEqual(settings(port: 65_536).validationError(), "invalid_port")
        XCTAssertNil(settings(port: 443).validationError())
        for server in ["http://127.0.0.1:8080", "http://localhost:9", "https://ntfy.example.com/base"] {
            XCTAssertNil(settings(server: server).validationError(), server)
        }
        for server in ["http://ntfy.sh", "ftp://ntfy.sh", "ntfy.sh", "", "https://", "https://u:p@ntfy.sh", "https://ntfy.sh?x=1"] {
            XCTAssertEqual(settings(server: server).validationError(), "invalid_ntfy_server", server)
        }
        for topic in ["short", String(repeating: "a", count: 65), "with space1", "umlaut-ä-123", "a/b-cdefgh"] {
            XCTAssertEqual(settings(topic: topic).validationError(), "invalid_ntfy_topic", topic)
        }
        XCTAssertNil(settings(topic: String(repeating: "A_-9", count: 16)).validationError())
    }

    func testOriginRandomTopicAndVaultCompatibility() throws {
        XCTAssertEqual(settings().origin, origin)
        XCTAssertEqual(settings().rpID, rpID)
        XCTAssertEqual(settings(port: 443).origin, "https://\(rpID)")

        let topic = RemoteSettings.randomTopic()
        XCTAssertTrue(topic.hasPrefix("finksafe-"))
        XCTAssertEqual(topic.count, 31)
        XCTAssertNil(settings(topic: topic).validationError())
        XCTAssertNotEqual(topic, RemoteSettings.randomTopic())

        let old = try JSONDecoder.vault.decode(VaultData.self, from: Data(#"{"version":1,"entries":[],"agentKeys":[]}"#.utf8))
        XCTAssertNil(old.remote)

        var data = VaultData()
        var remote = settings()
        remote.ntfyToken = "tk_secret"
        remote.credentials = [RemoteCredential(id: "abc", publicKey: "AAAA", name: "iPhone", signCount: 3,
                                               created: Date(timeIntervalSince1970: 1_800_000_000))]
        data.remote = remote
        let decoded = try JSONDecoder.vault.decode(VaultData.self, from: JSONEncoder.vault.encode(data))
        XCTAssertEqual(decoded, data)
    }
}
