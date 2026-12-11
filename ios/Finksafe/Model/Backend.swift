import Foundation

/// What the app asks the paired Mac. RemoteBackend talks to the broker; DemoBackend (DEBUG) fakes it.
protocol Backend: Sendable {
    func status() async throws -> DeviceStatus
    /// Face ID, then approve. `remember` (command requests only) is sent as `remember`; nil for access requests.
    /// Returns the granted minutes (0 for commands).
    func approve(request: String, remember: Bool?, reason: String) async throws -> Int
    func deny(request: String) async throws
    func lock() async throws
    /// Face ID, then grant without an agent request.
    func grant(entries: [String], minutes: Int, reason: String) async throws
    func updateToken(_ token: String?) async throws
    func unpair() async throws
}

struct RemoteBackend: Backend {
    let client: APIClient
    let device: String

    init(pairing: Pairing) {
        client = APIClient(origin: pairing.origin)
        device = pairing.deviceID
    }

    func status() async throws -> DeviceStatus {
        try await client.call(device: device, action: .status)
    }

    func approve(request: String, remember: Bool?, reason: String) async throws -> Int {
        struct Approved: Decodable { let minutes: Double? }
        let context = try await DeviceKeys.authenticate(reason: reason)
        var params: [String: Param] = ["request": .string(request)]
        if let remember { params["remember"] = .bool(remember) }
        let reply: Approved = try await client.call(device: device, action: .approve, params: params, context: context)
        return Int((reply.minutes ?? 0).rounded())
    }

    func deny(request: String) async throws {
        let _: Ack = try await client.call(device: device, action: .deny, params: ["request": .string(request)])
    }

    func lock() async throws {
        let _: Ack = try await client.call(device: device, action: .lock)
    }

    func grant(entries: [String], minutes: Int, reason: String) async throws {
        let context = try await DeviceKeys.authenticate(reason: reason)
        let _: Ack = try await client.call(device: device, action: .grant,
                                           params: ["entries": .strings(entries), "minutes": .int(minutes)], context: context)
    }

    func updateToken(_ token: String?) async throws {
        let _: Ack = try await client.call(device: device, action: .updateToken,
                                           params: ["apns_token": token.map(Param.string) ?? .null,
                                                    "apns_environment": .string(Push.environment)])
    }

    func unpair() async throws {
        let _: Ack = try await client.call(device: device, action: .unpair)
    }
}
