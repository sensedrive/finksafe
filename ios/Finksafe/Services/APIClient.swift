import Foundation
import LocalAuthentication

enum APIError: Error, Equatable {
    /// Error code from the broker (`{"status":"error","error":code}`).
    case server(String)
    case http(Int)
    case unreachable
    case malformed
}

/// Device API calls; the key follows from the action.
enum DeviceAction: String {
    case status, approve, deny, lock, grant, unpair, notaus
    case notausLift = "notaus_lift"
    case updateToken = "update_token"

    /// Actions that open access, and lifting the Not-Aus, need the approval key (Face ID); everything else the device
    /// key (triggering the Not-Aus too).
    var key: KeyRole {
        switch self {
        case .approve, .grant, .notausLift: .approval
        default: .device
        }
    }
}

/// JSON values for request bodies.
enum Param: Encodable, Equatable {
    case string(String)
    case int(Int)
    case bool(Bool)
    case strings([String])
    case null

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let value): try container.encode(value)
        case .int(let value): try container.encode(value)
        case .bool(let value): try container.encode(value)
        case .strings(let value): try container.encode(value)
        case .null: try container.encodeNil()
        }
    }
}

/// Talks to the approval server of the paired Mac (`/api/*`, POST JSON).
struct APIClient: Sendable {
    static let callPrefix = Data("finksafe-device-v1\n".utf8)
    static let pairPrefix = "finksafe-pair-v1\n"

    let origin: URL
    /// Per request; nil = the session's 15 seconds. The Not-Aus uses less so the fallback starts soon.
    var timeout: TimeInterval? = nil

    private static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 30
        configuration.urlCache = nil
        return URLSession(configuration: configuration)
    }()

    struct PairReply: Decodable {
        let device: String
        let mac: String
    }

    /// `POST /api/pair`. The signatures cover the token and both keys exactly as sent.
    func pair(token: String, name: String, deviceKey: String, approvalKey: String, apnsToken: String?,
              deviceSignature: Data, approvalSignature: Data) async throws -> PairReply {
        let body: [String: Param] = [
            "token": .string(token), "name": .string(name),
            "device_key": .string(deviceKey), "approval_key": .string(approvalKey),
            "apns_token": apnsToken.map(Param.string) ?? .null, "apns_environment": .string(Push.environment),
            "device_signature": .string(deviceSignature.base64URLEncodedString()),
            "approval_signature": .string(approvalSignature.base64URLEncodedString()),
        ]
        return try await post("api/pair", body: try JSONEncoder().encode(body))
    }

    /// Fetches a challenge, then sends the call signed over the exact body bytes.
    /// Approval actions need `context` from `DeviceKeys.authenticate`.
    func call<Reply: Decodable>(device: String, action: DeviceAction, params: [String: Param] = [:],
                                context: LAContext? = nil) async throws -> Reply {
        let challenge: ChallengeReply = try await post("api/challenge", body: try JSONEncoder().encode(["device": device]))
        let body = try JSONEncoder().encode(CallBody(device: device, challenge: challenge.challenge, action: action.rawValue, params: params))
        let signature = try DeviceKeys.sign(Self.callPrefix + body, role: action.key, context: context)
        return try await post("api/call", body: body, signature: signature.base64URLEncodedString())
    }

    private func post<Reply: Decodable>(_ path: String, body: Data, signature: String? = nil) async throws -> Reply {
        var request = URLRequest(url: origin.appending(path: path))
        request.httpMethod = "POST"
        if let timeout { request.timeoutInterval = timeout }
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let signature { request.setValue(signature, forHTTPHeaderField: "X-Finksafe-Signature") }
        request.httpBody = body
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await Self.session.data(for: request)
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch {
            throw APIError.unreachable
        }
        if let failure = try? JSONDecoder().decode(FailureReply.self, from: data), failure.status == "error" {
            throw APIError.server(failure.error ?? "unknown")
        }
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw APIError.http(http.statusCode)
        }
        do {
            return try JSONDecoder().decode(Reply.self, from: data)
        } catch {
            throw APIError.malformed
        }
    }

    private struct ChallengeReply: Decodable {
        let challenge: String
    }

    private struct CallBody: Encodable {
        let device: String
        let challenge: String
        let action: String
        let params: [String: Param]
    }

    private struct FailureReply: Decodable {
        let status: String?
        let error: String?
    }
}

/// Any JSON object; for replies whose content does not matter.
struct Ack: Decodable {}
