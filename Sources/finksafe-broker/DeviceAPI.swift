// iPhone app API (local://iphone-contract.md): pairing with a one-time token, then calls signed by the device's
// Secure Enclave keys over the exact request body and a single-use challenge. Opening access (approve, grant) needs
// the approval key, which the iPhone only uses after Face ID.
import FinksafeCore
import Foundation

enum DeviceAPI {
    static let signatureHeader = "x-finksafe-signature"
    /// Actions that open access: the approval key (Face ID) must sign them.
    /// Lifting the Not-Aus counts as opening (Face ID); triggering it is a device action like `lock`.
    static let approvalActions: Set<String> = ["approve", "grant", "notaus_lift"]
    static let deviceActions: Set<String> = ["status", "deny", "lock", "notaus", "update_token", "unpair"]

    static func route(_ action: String, headers: [String: String], body: Data) async -> PageResponse {
        switch action {
        case "pair": return pair(body)
        case "challenge": return challenge(body)
        case "call": return await call(headers: headers, body: body)
        default: return .error("not_found", status: 404)
        }
    }

    // MARK: pairing

    private static func pair(_ body: Data) -> PageResponse {
        guard let input = JSON(data: body),
              case .string(let token)? = input["token"], case .string(let deviceKeyText)? = input["device_key"],
              case .string(let approvalKeyText)? = input["approval_key"],
              case .string(let deviceSignature)? = input["device_signature"],
              case .string(let approvalSignature)? = input["approval_signature"],
              let deviceKey = DeviceAuth.normalizePublicKey(deviceKeyText),
              let approvalKey = DeviceAuth.normalizePublicKey(approvalKeyText), deviceKey != approvalKey
        else { return .error("invalid_request") }
        let name = cleanLabel(input["name"]?.text ?? "").isEmpty ? "iPhone" : cleanLabel(input["name"]?.text ?? "")
        let environment = input["apns_environment"]?.text == "production" ? "production" : "sandbox"
        let apnsToken = validAPNsToken(input["apns_token"])
        let message = Data((DeviceAuth.pairPrefix + token + "\n" + deviceKeyText + "\n" + approvalKeyText).utf8)
        guard DeviceAuth.verify(signature: deviceSignature, message: message, publicKey: deviceKey),
              DeviceAuth.verify(signature: approvalSignature, message: message, publicKey: approvalKey)
        else { return .error("bad_signature", status: 403) }
        // Token last: a wrong signature must not burn the user's QR code.
        guard desk.consumePairing(token) else { return .error("not_found", status: 404) }
        let device = RemoteDevice(
            id: RemoteDevice.newID(), name: name, deviceKey: deviceKey, approvalKey: approvalKey,
            apnsToken: apnsToken, apnsEnvironment: environment, created: Date(), lastSeen: Date()
        )
        do {
            let host: String = try vault.mutate { data in
                guard var settings = data.remote else { throw VaultFailure("not_configured") }
                settings.devices.append(device)
                data.remote = settings
                return settings.host
            }
            audit.append(actor: .object(["kind": .string("app"), "name": .string("iPhone-Kopplung")]), action: "remote_pair",
                         entry: nil, detail: name, result: "ok", durationMs: nil)
            logLine("finksafe-broker", "iPhone paired (\(apnsToken == nil ? "no push" : environment))")
            return .json(["status": .string("paired"), "device": .string(device.id), "mac": .string(host)])
        } catch let failure as VaultFailure {
            return .error(failure.code, status: 409)
        } catch {
            return .error("keychain_failed", status: 500)
        }
    }

    private static func validAPNsToken(_ value: JSON?) -> String? {
        guard case .string(let text)? = value else { return nil }
        let token = text.lowercased()
        return RemoteDevice.isValidAPNsToken(token) ? token : nil
    }

    // MARK: calls

    private static func device(_ id: String) -> RemoteDevice? {
        vault.snapshot().remote?.devices.first { $0.id == id }
    }

    private static func challenge(_ body: Data) -> PageResponse {
        guard case .string(let id)? = JSON(data: body)?["device"], device(id) != nil else { return .error("unknown_device", status: 404) }
        return .json(["challenge": .string(desk.deviceChallenge(for: id))])
    }

    private static func call(headers: [String: String], body: Data) async -> PageResponse {
        let started = Date()
        guard let input = JSON(data: body), case .string(let deviceID)? = input["device"],
              case .string(let challenge)? = input["challenge"], case .string(let action)? = input["action"],
              approvalActions.contains(action) || deviceActions.contains(action)
        else { return .error("invalid_request") }
        guard let device = device(deviceID) else { return .error("unknown_device", status: 404) }
        guard let signature = headers[signatureHeader] else { return .error("bad_signature", status: 403) }
        let message = Data(DeviceAuth.callPrefix.utf8) + body
        let needsApproval = approvalActions.contains(action)
        guard DeviceAuth.verify(signature: signature, message: message, publicKey: needsApproval ? device.approvalKey : device.deviceKey) else {
            let wrongKey = needsApproval && DeviceAuth.verify(signature: signature, message: message, publicKey: device.deviceKey)
            logLine("finksafe-broker", "iPhone call \(action) rejected: \(wrongKey ? "wrong key" : "bad signature")")
            return .error(wrongKey ? "wrong_key" : "bad_signature", status: 403)
        }
        guard desk.takeDeviceChallenge(challenge, device: device.id) else { return .error("wrong_challenge", status: 403) }
        try? vault.mutate { data in
            guard let index = data.remote?.devices.firstIndex(where: { $0.id == device.id }) else { return }
            data.remote?.devices[index].lastSeen = Date()
        }
        let params = input["params"] ?? .object([:])
        let approver = Approver.device(device.name)
        func text(_ key: String) -> String? { if case .string(let value)? = params[key] { value } else { nil } }

        switch action {
        case "status":
            return .json(status(for: device))

        case "approve":
            guard let id = text("request") else { return .error("invalid_request") }
            switch approveRequest(id, by: approver, remember: params["remember"] == .bool(true), started: started) {
            case .success(let request): return .json(["status": .string("approved"), "minutes": .number(Double(minutes(request)))])
            case .failure(let problem): return .error(problem.code, status: 409)
            }

        case "deny":
            guard let id = text("request") else { return .error("invalid_request") }
            switch denyRequest(id, by: approver, started: started) {
            case .success: return .json(["status": .string("denied")])
            case .failure(let problem): return .error(problem.code, status: 409)
            }

        case "lock":
            grants.lock()
            engine.invalidateAll()
            lastActivity.record("Gesperrt vom iPhone „\(device.name)“")
            logLine("finksafe-broker", "locked from iPhone")
            audit.append(actor: approver.actor, action: "lock", entry: nil, detail: "alle Freigaben beendet", result: "locked",
                         durationMs: milliseconds(since: started))
            return .json(["status": .string("locked")])

        case "notaus", "notaus_lift":
            let active = action == "notaus"
            let reply = setEmergency(active: active, actor: approver.actor, via: "iphone", started: started)
            guard reply["ok"] != .bool(false) else { return .error(reply["error"]?.text ?? "error", status: 409) }
            return .json(["status": .string(active ? "triggered" : "lifted"), "notaus": emergencyJSON()])

        case "grant":
            guard case .array(let items)? = params["entries"], (1...50).contains(items.count),
                  case .number(let minutes)? = params["minutes"], minutes.isFinite, (1...60).contains(minutes.rounded())
            else { return .error("invalid_request") }
            let entries = vault.snapshot().entries
            let ids = items.compactMap { item -> String? in if case .string(let id) = item { id } else { nil } }
            guard ids.count == items.count, Set(ids).isSubset(of: Set(entries.map(\.id))) else { return .error("unknown_entry", status: 409) }
            let seconds = minutes.rounded() * 60
            guard !vault.emergencyActive else {
                audit.append(actor: approver.actor, action: "grant", entry: nil, detail: "\(ids.count) Einträge",
                             result: DenyReason.emergencyStop.rawValue, durationMs: milliseconds(since: started))
                return .error(DenyReason.emergencyStop.rawValue, status: 409)
            }
            guard let grant = grants.grant(entries: Set(ids), duration: seconds, source: approver.grantSource) else {
                return .error("invalid_request")
            }
            let names = entryNames(ids.sorted())
            lastActivity.record("Freigabe vom iPhone „\(device.name)“ (\(ids.count) Einträge)")
            logLine("finksafe-broker", "granted \(grant.id) from iPhone for \(Int(seconds))s, \(ids.count) entries")
            audit.append(actor: approver.actor, action: "grant", entry: nil, detail: "\(names.joined(separator: ", ")) · \(Int(minutes.rounded())) min",
                         result: "ok", durationMs: milliseconds(since: started))
            return .json(["status": .string("granted"), "remaining": .number(seconds)])

        case "update_token":
            let token = validAPNsToken(params["apns_token"])
            let environment = text("apns_environment") == "production" ? "production" : "sandbox"
            try? vault.mutate { data in
                guard let index = data.remote?.devices.firstIndex(where: { $0.id == device.id }) else { return }
                data.remote?.devices[index].apnsToken = token
                data.remote?.devices[index].apnsEnvironment = environment
            }
            return .json(["status": .string("ok")])

        default: // unpair
            try? vault.mutate { data in data.remote?.devices.removeAll { $0.id == device.id } }
            audit.append(actor: approver.actor, action: "remote_device_delete", entry: nil, detail: device.name, result: "ok",
                         durationMs: milliseconds(since: started))
            return .json(["status": .string("unpaired")])
        }
    }

    // MARK: status

    static func status(for device: RemoteDevice) -> [String: JSON] {
        let data = vault.snapshot()
        let now = SystemContinuousClock().now()
        let byID = Dictionary(data.entries.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let pending = desk.pending().map { request -> JSON in
            .object([
                "id": .string(request.id),
                "agent": .object([
                    "name": .string(agentName(request)), "verified": request.agent["verified"] ?? .bool(false),
                    "client": request.agent["client"] ?? .null,
                ]),
                "entries": .array(request.entries.map { id in
                    let entry = byID[id]
                    return .object([
                        "id": .string(id), "name": .string(entry?.name ?? id),
                        "plugin": .string(entry.map { plugins[$0.plugin]?.name ?? $0.plugin } ?? "gelöscht"),
                    ])
                }),
                "minutes": .number(Double(minutes(request))), "reason": .string(request.reason),
                "kind": .string(request.isCommand ? "command" : "access"), "command": request.command ?? .null,
                "expires_in": .number(max(0, (request.expiresAt - now).rounded(.up))),
            ])
        }
        let active = grants.active().map { item -> JSON in
            .object([
                "id": .string(item.grant.id), "source": .string(item.grant.source),
                "entries": item.grant.entries.map { ids in .array(entryNames(ids.sorted()).map { .string($0) }) } ?? .null,
                "remaining": .number(item.remaining.rounded(.up)),
            ])
        }
        let activity = audit.page(limit: 20, beforeSeq: nil, entry: nil, agent: nil).records.map { record -> JSON in
            .object([
                "at": record["time"] ?? .null, "actor": record["actor"]?["name"] ?? .null, "action": record["action"] ?? .null,
                "entry": record["entry"]?["name"] ?? .null, "detail": record["detail"] ?? .null, "result": record["result"] ?? .null,
            ])
        }
        let entries = entryList()["entries"] ?? .array([])
        return [
            "status": .string("ok"), "mac": .string(data.remote?.host ?? ""),
            "device": .object(["id": .string(device.id), "name": .string(device.name)]),
            "pending": .array(pending), "grants": .array(active), "entries": entries, "activity": .array(activity),
            "notaus": emergencyJSON(),
        ]
    }
}

// MARK: APNs

/// Sends pushes straight to Apple (HTTP/2). The provider JWT is reused for 40 minutes (Apple allows one refresh per 20).
final class APNsSender: @unchecked Sendable {
    private let mutex = NSLock()
    private var cached: (key: String, token: String, at: Date)?
    /// e2e only: replaces https://api(.sandbox).push.apple.com.
    let endpoint: URL?

    init(endpoint: URL?) { self.endpoint = endpoint }

    private func jwt(_ settings: APNsSettings) throws -> String {
        let key = settings.teamID + settings.keyID
        if let cached = mutex.withLock({ cached }), cached.key == key, Date().timeIntervalSince(cached.at) < 40 * 60 { return cached.token }
        let token = try APNs.token(settings: settings, issuedAt: Date())
        mutex.withLock { cached = (key, token, Date()) }
        return token
    }

    /// nil on success, else a short reason. Drops the device token when Apple says it is gone.
    func send(_ payload: Data, to device: RemoteDevice, settings: APNsSettings) async -> String? {
        guard let token = device.apnsToken else { return "kein Push-Token" }
        let base = endpoint?.absoluteString ?? "https://\(APNs.host(environment: device.apnsEnvironment))"
        guard let url = URL(string: "\(base)/3/device/\(token)") else { return "ungültige Adresse" }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = payload
        do {
            request.setValue("bearer \(try jwt(settings))", forHTTPHeaderField: "authorization")
        } catch {
            return "APNs-Schlüssel unbrauchbar"
        }
        request.setValue(settings.topic, forHTTPHeaderField: "apns-topic")
        request.setValue("alert", forHTTPHeaderField: "apns-push-type")
        request.setValue("10", forHTTPHeaderField: "apns-priority")
        request.setValue(String(Int(Date().timeIntervalSince1970) + 300), forHTTPHeaderField: "apns-expiration")
        request.setValue("application/json", forHTTPHeaderField: "content-type")
        do {
            let response = try await pushTransport.send(request)
            if response.status == 200 { return nil }
            let reason = JSON(data: response.body)?["reason"]?.text ?? ""
            if response.status == 410 || reason == "BadDeviceToken" || reason == "Unregistered" {
                try? vault.mutate { data in
                    guard let index = data.remote?.devices.firstIndex(where: { $0.id == device.id }) else { return }
                    data.remote?.devices[index].apnsToken = nil
                }
            }
            return "HTTP \(response.status)\(reason.isEmpty ? "" : " \(reason)")"
        } catch {
            return "nicht erreichbar"
        }
    }

    /// Pushes to every device with a token; returns how many succeeded and the first problem.
    func broadcast(_ payload: Data, settings: RemoteSettings) async -> (sent: Int, problem: String?) {
        guard let apns = settings.apns else { return (0, nil) }
        var sent = 0
        var problem: String?
        for device in settings.devices where device.apnsToken != nil {
            if let reason = await send(payload, to: device, settings: apns) {
                logLine("finksafe-broker", "APNs push failed: \(reason)")
                problem = problem ?? reason
            } else {
                sent += 1
            }
        }
        return (sent, problem)
    }
}

let apnsSender = APNsSender(endpoint: profile.allowsVaultDeletion ? option("--apns-endpoint").flatMap(URL.init(string:)) : nil)
