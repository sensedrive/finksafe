// Approval pages for the Fernfreigabe: plain HTTP on 127.0.0.1, exposed in the tailnet by `tailscale serve`
// (which terminates HTTPS). Nothing here grants access without a verified passkey assertion.
import FinksafeCore
import Foundation
#if canImport(Network)
import Network
#endif

struct PageResponse {
    var status: Int
    var contentType: String
    var body: Data

    static func json(_ object: [String: JSON], status: Int = 200) -> PageResponse {
        PageResponse(status: status, contentType: "application/json", body: JSON.object(object).data())
    }

    static func error(_ code: String, status: Int = 400) -> PageResponse {
        .json(["status": .string("error"), "error": .string(code)], status: status)
    }

    static func html(_ text: String, status: Int = 200) -> PageResponse {
        PageResponse(status: status, contentType: "text/html; charset=utf-8", body: Data(text.utf8))
    }
}

enum ApprovalServer {
    static let maxHeaderBytes = 16 * 1024
    static let maxBodyBytes = 64 * 1024
    static let queue = DispatchQueue(label: "broker.approval")

    static func start(port: UInt16) -> Bool {
        guard let listener = try? Loopback.listener(port: port) else { return false }
        listener.newConnectionHandler = { serve($0) }
        guard Loopback.start(listener, on: queue) else {
            listener.cancel()
            return false
        }
        return true
    }

    /// Starts now or, if the port is still taken (e.g. by the previous broker's connections), retries for a minute.
    static func startEventually(port: UInt16, attempt: Int = 1) {
        if start(port: port) {
            if attempt > 1 { logLine("finksafe-broker", "approval pages listening on 127.0.0.1:\(port)") }
            return
        }
        guard attempt < 20 else {
            logLine("finksafe-broker", "approval pages unavailable: 127.0.0.1:\(port) in use")
            return
        }
        // Not on `queue`: Loopback.start waits for listener events delivered there.
        DispatchQueue.global().asyncAfter(deadline: .now() + 3) { startEventually(port: port, attempt: attempt + 1) }
    }

    // MARK: HTTP/1.1 (one request per connection)

    private static func serve(_ connection: LoopbackConnection) {
        var buffer = Data()
        var answered = false
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 15) { if !answered { connection.cancel() } }
        func receive() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
                if let data { buffer.append(data) }
                guard error == nil else { connection.cancel(); return }
                switch parse(buffer) {
                case .incomplete:
                    if complete { connection.cancel() } else { receive() }
                case .invalid(let status):
                    answered = true
                    send(PageResponse(status: status, contentType: "text/plain; charset=utf-8", body: Data("bad request".utf8)), on: connection)
                case .request(let method, let path, let headers, let body):
                    answered = true
                    Task {
                        let response = await route(method: method, path: path, headers: headers, body: body)
                        queue.async { send(response, on: connection) }
                    }
                }
            }
        }
        receive()
    }

    private enum Parsed {
        case incomplete
        case invalid(Int)
        case request(method: String, path: String, headers: [String: String], body: Data)
    }

    private static func parse(_ buffer: Data) -> Parsed {
        guard let end = buffer.range(of: Data("\r\n\r\n".utf8)) else {
            return buffer.count > maxHeaderBytes ? .invalid(431) : .incomplete
        }
        guard end.lowerBound <= maxHeaderBytes, let head = String(data: buffer[buffer.startIndex..<end.lowerBound], encoding: .utf8) else {
            return .invalid(431)
        }
        var lines = head.components(separatedBy: "\r\n")
        let requestLine = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: false)
        guard requestLine.count == 3, requestLine[2].hasPrefix("HTTP/1.") else { return .invalid(400) }
        var headers: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { return .invalid(400) }
            headers[line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        if headers["transfer-encoding"] != nil { return .invalid(501) }
        let length = Int(headers["content-length"] ?? "0") ?? -1
        guard (0...maxBodyBytes).contains(length) else { return .invalid(413) }
        let bodyStart = end.upperBound
        guard buffer.count - (bodyStart - buffer.startIndex) >= length else { return .incomplete }
        let body = Data(buffer[bodyStart..<(bodyStart + length)])
        let path = String(requestLine[1].split(separator: "?", maxSplits: 1).first ?? "")
        return .request(method: String(requestLine[0]), path: path, headers: headers, body: body)
    }

    private static func send(_ response: PageResponse, on connection: LoopbackConnection) {
        let reason = HTTPURLResponse.localizedString(forStatusCode: response.status).capitalized
        var head = "HTTP/1.1 \(response.status) \(reason)\r\n"
        let headers = [
            "Content-Type": response.contentType, "Content-Length": "\(response.body.count)", "Connection": "close",
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ]
        for (name, value) in headers.sorted(by: { $0.key < $1.key }) { head += "\(name): \(value)\r\n" }
        head += "\r\n"
        // The client closes first (Connection: close), so TIME_WAIT stays on its side and a restarted broker can bind.
        connection.send(content: Data(head.utf8) + response.body, completion: .contentProcessed { _ in
            Loopback.closeAfterPeer(connection, on: queue)
        })
    }

    // MARK: routes

    static func route(method: String, path: String, headers: [String: String], body: Data) async -> PageResponse {
        let parts = path.split(separator: "/").map(String.init)
        if method == "GET", parts == ["static", "app.js"] {
            return PageResponse(status: 200, contentType: "text/javascript; charset=utf-8", body: Data(ApprovalPages.script.utf8))
        }
        if method == "GET", parts == ["static", "app.css"] {
            return PageResponse(status: 200, contentType: "text/css; charset=utf-8", body: Data(ApprovalPages.style.utf8))
        }
        guard let settings = vault.snapshot().remote else {
            return method == "GET" ? .html(ApprovalPages.message("Fernfreigabe ist nicht eingerichtet."), status: 404) : .error("not_configured", status: 404)
        }
        if method == "POST" {
            // JSON only: a foreign page cannot send it without a CORS preflight, which is never answered.
            guard headers["content-type"]?.lowercased().hasPrefix("application/json") == true else { return .error("unsupported_media_type", status: 415) }
        }
        switch (method, parts.count, parts.first) {
        case ("POST", 2, "api") where parts[1] == "notaus": return receiveDirectEmergency(body)
        case ("POST", 2, "api"): return await DeviceAPI.route(parts[1], headers: headers, body: body)
        case ("GET", 2, "r"): return requestPage(parts[1])
        case ("POST", 3, "r"): return await requestAction(parts[1], parts[2], body: body, settings: settings)
        case ("GET", 2, "enroll"): return enrollPage(parts[1])
        case ("POST", 3, "enroll"): return enrollAction(parts[1], parts[2], body: body, settings: settings)
        default: return method == "GET" ? .html(ApprovalPages.message("Nicht gefunden."), status: 404) : .error("not_found", status: 404)
        }
    }

    private static func requestPage(_ id: String) -> PageResponse {
        guard let request = desk.request(id) else { return .html(ApprovalPages.message("Diese Anfrage gibt es nicht (mehr)."), status: 404) }
        switch request.state {
        case .pending where request.isCommand:
            let command = request.command ?? .null
            func list(_ key: String) -> [String] { if case .array(let items)? = command[key] { items.map(\.text) } else { [] } }
            let risks: [String] = if case .array(let items)? = command["risks"] { items.compactMap { $0["text"]?.text } } else { [] }
            return .html(ApprovalPages.command(
                id: request.id, agent: agentName(request), verified: request.agent["verified"] == .bool(true),
                client: request.agent["client"].flatMap { if case .string(let value) = $0 { value } else { nil } },
                reason: request.reason, entry: command["entry_name"]?.text ?? "?", argv: list("argv_display"),
                envKeys: list("env_keys"), stdin: command["stdin"] == .bool(true), files: list("files"),
                cwd: command["cwd"].flatMap { if case .string(let value) = $0 { value } else { nil } },
                risks: risks, persists: command["persists"].flatMap { if case .string(let value) = $0 { value } else { nil } },
                expiresIn: Int(max(0, request.expiresAt - SystemContinuousClock().now()))
            ))
        case .pending:
            let entries = vault.snapshot().entries
            let items = request.entries.map { id -> (String, String) in
                let entry = entries.first { $0.id == id }
                return (entry?.name ?? id, entry.map { plugins[$0.plugin]?.name ?? $0.plugin } ?? "gelöscht")
            }
            let remaining = Int(max(0, request.expiresAt - SystemContinuousClock().now()))
            return .html(ApprovalPages.request(
                id: request.id, agent: agentName(request), verified: request.agent["verified"] == .bool(true),
                client: request.agent["client"].flatMap { if case .string(let value) = $0 { value } else { nil } },
                reason: request.reason, entries: items, minutes: minutes(request), expiresIn: remaining
            ))
        case .approved: return .html(ApprovalPages.message("Freigegeben.", tone: "ok"))
        case .denied: return .html(ApprovalPages.message("Abgelehnt.", tone: "denied"))
        case .expired: return .html(ApprovalPages.message("Abgelaufen – der Agent muss neu anfragen.", tone: "denied"))
        }
    }

    private static func requestAction(_ id: String, _ action: String, body: Data, settings: RemoteSettings) async -> PageResponse {
        let started = Date()
        guard desk.request(id) != nil else { return .error("not_found", status: 404) }
        switch action {
        case "options":
            guard let challenge = desk.newChallenge(for: id) else { return .error("not_pending", status: 409) }
            return .json(["publicKey": .object([
                "challenge": .string(challenge), "rpId": .string(settings.rpID),
                "allowCredentials": .array(settings.credentials.map { .object(["type": .string("public-key"), "id": .string($0.id)]) }),
                "userVerification": .string("required"), "timeout": .number(120_000),
            ])])

        case "approve":
            guard let credential = JSON(data: body), case .object = credential else { return .error("malformed") }
            guard let challenge = desk.takeChallenge(for: id) else { return .error("not_pending", status: 409) }
            let verified: (id: String, signCount: UInt32)
            do {
                verified = try WebAuthn.verifyAssertion(credential, challenge: challenge, origin: settings.origin, rpID: settings.rpID,
                                                         credentials: settings.credentials)
            } catch {
                let code = (error as? WebAuthn.Failure)?.code ?? "malformed"
                logLine("finksafe-broker", "approval assertion rejected: \(code)")
                audit.append(actor: .object(["kind": .string("app"), "name": .string("Fernfreigabe")]), action: "approve_request", entry: nil,
                             detail: desk.request(id).map { "\(agentName($0)): \(requestSummary($0))" }, result: code,
                             durationMs: milliseconds(since: started))
                return .error(code, status: 403)
            }
            let name = settings.credentials.first { $0.id == verified.id }?.name ?? "Passkey"
            try? vault.mutate { data in
                guard let index = data.remote?.credentials.firstIndex(where: { $0.id == verified.id }) else { return }
                data.remote?.credentials[index].signCount = verified.signCount
            }
            switch approveRequest(id, by: .passkey(name), remember: credential["remember"] == .bool(true), started: started) {
            case .success(let request): return .json(["status": .string("approved"), "minutes": .number(Double(minutes(request)))])
            case .failure(let problem): return .error(problem.code, status: 409)
            }

        case "deny":
            switch denyRequest(id, by: .page, started: started) {
            case .success: return .json(["status": .string("denied")])
            case .failure(let problem): return .error(problem.code, status: 409)
            }

        default:
            return .error("not_found", status: 404)
        }
    }

    private static func enrollPage(_ token: String) -> PageResponse {
        guard desk.enrollmentChallenge(token) != nil else {
            return .html(ApprovalPages.message("Dieser Einrichtungslink ist abgelaufen. Erzeuge in der App einen neuen."), status: 404)
        }
        return .html(ApprovalPages.enroll(token: token))
    }

    private static func enrollAction(_ token: String, _ action: String, body: Data, settings: RemoteSettings) -> PageResponse {
        switch action {
        case "options":
            guard let challenge = desk.enrollmentChallenge(token) else { return .error("not_found", status: 404) }
            let user = SecureRandom.bytes(16)
            let shortHost = settings.host.split(separator: ".").first.map(String.init) ?? settings.host
            return .json(["publicKey": .object([
                "challenge": .string(challenge),
                "rp": .object(["id": .string(settings.rpID), "name": .string("Finksafe")]),
                "user": .object([
                    "id": .string(Base64URL.encode(user)), "name": .string("finksafe@\(shortHost)"),
                    "displayName": .string("Finksafe (\(shortHost))"),
                ]),
                "pubKeyCredParams": .array([.object(["type": .string("public-key"), "alg": .number(-7)])]),
                "authenticatorSelection": .object(["residentKey": .string("preferred"), "userVerification": .string("required")]),
                "excludeCredentials": .array(settings.credentials.map { .object(["type": .string("public-key"), "id": .string($0.id)]) }),
                "attestation": .string("none"), "timeout": .number(120_000),
            ])])

        case "finish":
            guard let input = JSON(data: body), case .object? = input["credential"] else { return .error("malformed") }
            guard let challenge = desk.finishEnrollment(token) else { return .error("not_found", status: 404) }
            let name = cleanLabel(input["name"]?.text ?? "").isEmpty ? "iPhone" : cleanLabel(input["name"]?.text ?? "")
            do {
                let created = try WebAuthn.verifyRegistration(input["credential"]!, challenge: challenge, origin: settings.origin, rpID: settings.rpID)
                try vault.mutate { data in
                    guard var current = data.remote, current.host == settings.host else { throw VaultFailure("not_configured") }
                    guard !current.credentials.contains(where: { $0.id == created.id }) else { return }
                    current.credentials.append(RemoteCredential(
                        id: created.id, publicKey: created.publicKey.base64EncodedString(), name: name,
                        signCount: created.signCount, created: Date()
                    ))
                    data.remote = current
                }
                audit.append(actor: .object(["kind": .string("app"), "name": .string("Fernfreigabe-Einrichtung")]), action: "remote_enroll",
                             entry: nil, detail: "Passkey „\(name)“", result: "ok", durationMs: nil)
                logLine("finksafe-broker", "remote passkey added")
                return .json(["status": .string("enrolled")])
            } catch let failure as WebAuthn.Failure {
                return .error(failure.code, status: 403)
            } catch let failure as VaultFailure {
                return .error(failure.code, status: 409)
            } catch {
                return .error("keychain_failed", status: 500)
            }

        default:
            return .error("not_found", status: 404)
        }
    }
}
