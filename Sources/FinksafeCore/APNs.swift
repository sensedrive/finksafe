import Crypto
import Foundation

/// Apple push: provider token and payloads. Sending lives in the broker.
public enum APNs {
    public struct Failure: Error, Equatable, CustomStringConvertible {
        public let code: String
        init(_ code: String) { self.code = code }
        public var description: String { code }
    }

    public static func host(environment: String) -> String {
        environment == "production" ? "api.push.apple.com" : "api.sandbox.push.apple.com"
    }

    /// ES256 JWT {alg:ES256,kid} . {iss:teamID, iat} – signature raw r||s (JOSE), base64url.
    /// Throws `invalid_apns_key` when the PEM is no P-256 key.
    public static func token(settings: APNsSettings, issuedAt: Date) throws -> String {
        guard let key = settings.signingKey() else { throw Failure("invalid_apns_key") }
        let header = try json(["alg": "ES256", "kid": settings.keyID])
        let claims = try json(["iss": settings.teamID, "iat": Int(issuedAt.timeIntervalSince1970)])
        let input = Base64URL.encode(header) + "." + Base64URL.encode(claims)
        let signature = try key.signature(for: Data(input.utf8))
        return input + "." + Base64URL.encode(signature.rawRepresentation)
    }

    /// Alert payload for an access request: title, body, category, request id. No entry names, no reason.
    public static func requestPayload(requestID: String, agent: String, entryCount: Int, minutes: Int) -> Data {
        let entries = entryCount == 1 ? "1 Eintrag" : "\(entryCount) Einträge"
        return payload(aps: [
            "alert": ["title": "Finksafe: Freigabe angefragt", "body": "\(agent) möchte \(entries) für \(minutes) Minuten."],
            "sound": "default",
            "category": "ACCESS_REQUEST",
            "interruption-level": "time-sensitive",
            "thread-id": "finksafe-requests",
        ], extra: ["request_id": requestID])
    }

    /// Alert payload for a command request (ADR 0006): no entry, tool or command text leaves the Mac; the app loads
    /// the details over its signed channel. Own category: approving needs the detail view, not a notification button.
    public static func commandPayload(requestID: String, agent: String) -> Data {
        payload(aps: [
            "alert": ["title": "Finksafe: Befehl angefragt", "body": "\(agent) möchte einen Befehl ausführen."],
            "sound": "default",
            "category": "COMMAND_REQUEST",
            "interruption-level": "time-sensitive",
            "thread-id": "finksafe-requests",
        ], extra: ["request_id": requestID])
    }

    public static func testPayload() -> Data {
        payload(aps: [
            "alert": ["title": "Finksafe: Testnachricht", "body": "Push-Nachrichten kommen an."],
            "sound": "default",
        ], extra: [:])
    }

    private static func payload(aps: [String: Any], extra: [String: Any]) -> Data {
        var object = extra
        object["aps"] = aps
        // Only strings and dictionaries: serialization cannot fail.
        return (try? json(object)) ?? Data()
    }

    private static func json(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }
}
