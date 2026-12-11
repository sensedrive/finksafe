import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public enum CheckResult: String, Sendable {
    case success
    case invalidCredentials = "invalid_credentials"
    case unavailable
    case notConfigured = "not_configured"
    case loginFailed = "login_failed"
    /// Plugin without HTTP (`base`): nothing to check, the entry serves commands only.
    case notSupported = "not_supported"
}

public enum EngineFailure: Error, Equatable, CustomStringConvertible {
    case unknownEntry
    case notConfigured(String)
    case invalidCredentials
    case loginFailed(String)
    case unavailable(String)
    case invalidRequest(String)
    case notSupported

    public var status: String {
        switch self {
        case .unknownEntry, .invalidRequest: "invalid_request"
        case .notConfigured: "not_configured"
        case .invalidCredentials: "invalid_credentials"
        case .loginFailed: "login_failed"
        case .unavailable: "unavailable"
        case .notSupported: "not_supported"
        }
    }

    public var description: String {
        switch self {
        case .unknownEntry: "unknown entry"
        case .notConfigured(let detail), .loginFailed(let detail), .unavailable(let detail), .invalidRequest(let detail): "\(status): \(detail)"
        case .invalidCredentials: "invalid credentials"
        case .notSupported: "plugin has no HTTP routes"
        }
    }

    var checkResult: CheckResult {
        switch self {
        case .notConfigured, .unknownEntry: .notConfigured
        case .invalidCredentials: .invalidCredentials
        case .loginFailed, .invalidRequest: .loginFailed
        case .unavailable: .unavailable
        case .notSupported: .notSupported
        }
    }
}

/// Runs plugin logins and routes agent requests for entries. Holds sessions in memory only.
public final class PluginEngine: @unchecked Sendable {
    public static let maxResponseBytes = 8 * 1024 * 1024

    struct Session {
        var vars: [String: JSON] = [:]
        var cookies: [String: String] = [:]
        var expiresAt: Date?
    }

    struct Context {
        let entry: VaultEntry
        let plugin: Plugin
        let base: URL
        var origin: String { Routing.origin(base) }
    }

    public let plugins: [String: Plugin]
    private let vault: Vault
    private let transport: HTTPTransport
    private let now: @Sendable () -> Date
    private let mutex = NSLock()
    private var sessions: [String: Session] = [:]

    public init(plugins: [String: Plugin], vault: Vault, transport: HTTPTransport, now: @escaping @Sendable () -> Date = { Date() }) {
        self.plugins = plugins
        self.vault = vault
        self.transport = transport
        self.now = now
    }

    public func invalidate(_ entryID: String) {
        mutex.withLock { _ = sessions.removeValue(forKey: entryID) }
    }

    public func invalidateAll() {
        mutex.withLock { sessions.removeAll() }
    }

    /// Rendered base URL of an entry, nil if the entry is incomplete.
    public func base(of entry: VaultEntry) -> URL? {
        (try? context(entry))?.base
    }

    // MARK: public operations

    /// Logs in fresh and runs the plugin check. For the human (app) and for MCP `check_login`.
    public func check(_ entry: VaultEntry) async -> CheckResult {
        do {
            let ctx = try context(entry)
            var session = Session()
            if !ctx.plugin.login.isEmpty {
                session = try await login(ctx)
                store(session, for: entry.id)
            }
            guard let check = ctx.plugin.check else { return .success }
            let path = try render(check.path, ctx, session.vars)
            guard Routing.isValidPath(path), let url = Routing.url(base: ctx.base, path: path, query: try check.query.sorted { $0.key < $1.key }
                .map { URLQueryItem(name: $0.key, value: try render($0.value, ctx, session.vars)) }) else {
                return .loginFailed
            }
            let response = try await send(RoutedRequest(method: check.method, path: path), url: url, ctx, &session)
            if check.success.contains(response.status) { return .success }
            if check.invalid.contains(response.status) { return .invalidCredentials }
            return .unavailable
        } catch let failure as EngineFailure {
            return failure.checkResult
        } catch {
            return .unavailable
        }
    }

    /// Routes one agent request: allowlist, login if needed, auth, one re-login on 401, redaction.
    public func request(_ entry: VaultEntry, _ request: RoutedRequest) async -> JSON {
        do {
            let ctx = try context(entry)
            guard ctx.plugin.allow.contains(where: { Routing.matches(glob: $0, path: request.path) }) else {
                throw EngineFailure.invalidRequest("path not allowed by plugin")
            }
            guard let url = Routing.url(base: ctx.base, path: request.path, query: request.query) else {
                throw EngineFailure.invalidRequest("path leaves base")
            }
            var session = try await currentSession(ctx)
            var response = try await send(request, url: url, ctx, &session)
            if response.status == 401, !ctx.plugin.login.isEmpty, !Task.isCancelled {
                invalidate(entry.id)
                session = try await login(ctx)
                response = try await send(request, url: url, ctx, &session)
            }
            if !ctx.plugin.login.isEmpty { store(session, for: entry.id) }
            guard response.body.count <= Self.maxResponseBytes else { throw EngineFailure.unavailable("response too large") }
            return reply(response, secrets: secrets(ctx, session), extraKeys: ctx.plugin.redactKeys)
        } catch let failure as EngineFailure {
            return .object(["status": .string(failure.status)])
        } catch {
            return .object(["status": .string("unavailable")])
        }
    }

    /// Generates a passkey and registers it with the site via the plugin's registration steps.
    public func createPasskey(_ entry: VaultEntry, field: String) async throws -> StoredPasskey {
        let ctx = try context(entry)
        guard !ctx.plugin.passkeyRegistration.isEmpty else { throw EngineFailure.invalidRequest("no_registration_flow") }
        var session = ctx.plugin.login.isEmpty ? Session() : try await login(ctx)
        var created: [String: StoredPasskey] = [:]
        try await run(ctx.plugin.passkeyRegistration, ctx, &session, created: &created)
        invalidate(entry.id)
        guard let passkey = created[field] else { throw EngineFailure.loginFailed("registration flow did not create \(field)") }
        return passkey
    }

    // MARK: sessions

    private func currentSession(_ ctx: Context) async throws -> Session {
        guard !ctx.plugin.login.isEmpty else { return Session() }
        let cached = mutex.withLock { sessions[ctx.entry.id] }
        if let cached, (cached.expiresAt ?? .distantFuture) > now().addingTimeInterval(5) { return cached }
        let session = try await login(ctx)
        store(session, for: ctx.entry.id)
        return session
    }

    private func store(_ session: Session, for entryID: String) {
        mutex.withLock { sessions[entryID] = session }
    }

    private func login(_ ctx: Context) async throws -> Session {
        var session = Session()
        var created: [String: StoredPasskey] = [:]
        try await run(ctx.plugin.login, ctx, &session, created: &created)
        var expiry = now().addingTimeInterval(ctx.plugin.sessionTTL ?? 600)
        if let template = ctx.plugin.sessionExpiresAt, let seconds = Double(try render(template, ctx, session.vars)) {
            expiry = min(expiry, Date(timeIntervalSince1970: seconds > 1e11 ? seconds / 1000 : seconds))
        }
        session.expiresAt = expiry
        return session
    }

    private func run(_ steps: [PluginStep], _ ctx: Context, _ session: inout Session, created: inout [String: StoredPasskey]) async throws {
        for step in steps {
            try Task.checkCancellation()
            if let field = step.when, !isSet(field, ctx) { continue }
            if let field = step.unless, isSet(field, ctx) { continue }
            switch step.kind {
            case .http(let method, let urlTemplate, let headers, let json, let form, let expect, let extract):
                guard let url = URL(string: try render(urlTemplate, ctx, session.vars)), Routing.sameOrigin(url, ctx.base) else {
                    throw EngineFailure.loginFailed("\(step.name): URL leaves the site")
                }
                var request = URLRequest(url: url)
                request.httpMethod = method
                for (name, value) in headers { request.setValue(try render(value, ctx, session.vars), forHTTPHeaderField: name) }
                if let json {
                    request.httpBody = try Template.render(json: json) { try resolve($0, ctx, session.vars) }.data()
                    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                } else if let form {
                    request.httpBody = Data(try form.sorted { $0.key < $1.key }
                        .map { "\(Routing.encode($0.key))=\(Routing.encode(try render($0.value, ctx, session.vars)))" }
                        .joined(separator: "&").utf8)
                    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
                }
                if request.value(forHTTPHeaderField: "Accept") == nil { request.setValue("application/json, text/html;q=0.9, */*;q=0.8", forHTTPHeaderField: "Accept") }
                if !session.cookies.isEmpty { request.setValue(cookieHeader(session.cookies), forHTTPHeaderField: "Cookie") }
                let response: HTTPResponse
                do {
                    response = try await transport.send(request)
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    throw EngineFailure.unavailable("\(step.name): \(error.localizedDescription)")
                }
                response.cookies.forEach { session.cookies[$0.name] = $0.value }
                let accepted = expect.map { $0.contains(response.status) } ?? (200..<300).contains(response.status)
                guard accepted else {
                    if [401, 403].contains(response.status) { throw EngineFailure.invalidCredentials }
                    throw EngineFailure.loginFailed("\(step.name): HTTP \(response.status)")
                }
                for (alias, source) in extract {
                    guard let value = Self.extract(source, from: response, cookies: session.cookies) else {
                        throw EngineFailure.loginFailed("\(step.name): could not extract \(alias)")
                    }
                    session.vars[alias] = value
                }
            case .passkeyAssert(let field, let options, let alias):
                guard let passkey = ctx.entry.passkeys[field] else { throw EngineFailure.notConfigured(field) }
                let rendered = try Template.render(json: .string(options)) { try resolve($0, ctx, session.vars) }
                do {
                    session.vars[alias] = try Passkeys.assert(options: rendered, passkey: passkey, origin: ctx.origin)
                } catch {
                    throw EngineFailure.loginFailed("\(step.name): \(error)")
                }
            case .passkeyCreate(let field, let options, let alias):
                let rendered = try Template.render(json: .string(options)) { try resolve($0, ctx, session.vars) }
                do {
                    let result = try Passkeys.create(options: rendered, origin: ctx.origin, defaultRPID: ctx.base.host ?? "")
                    created[field] = result.passkey
                    session.vars[alias] = result.response
                } catch {
                    throw EngineFailure.loginFailed("\(step.name): \(error)")
                }
            }
        }
    }

    // MARK: routed requests

    private func send(_ routed: RoutedRequest, url: URL, _ ctx: Context, _ session: inout Session) async throws -> HTTPResponse {
        var target = url
        if !ctx.plugin.authQuery.isEmpty, var components = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            let extra = try ctx.plugin.authQuery.sorted { $0.key < $1.key }
                .map { "\(Routing.encode($0.key))=\(Routing.encode(try render($0.value, ctx, session.vars)))" }
            components.percentEncodedQuery = ([components.percentEncodedQuery].compactMap { $0 } + extra).joined(separator: "&")
            target = components.url ?? url
        }
        var request = URLRequest(url: target)
        request.httpMethod = routed.method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body = routed.body {
            request.httpBody = body
            request.setValue(routed.contentType ?? "application/json", forHTTPHeaderField: "Content-Type")
        }
        for (name, value) in ctx.plugin.authHeaders { request.setValue(try render(value, ctx, session.vars), forHTTPHeaderField: name) }
        if ctx.plugin.authCookies, !session.cookies.isEmpty { request.setValue(cookieHeader(session.cookies), forHTTPHeaderField: "Cookie") }
        do {
            let response = try await transport.send(request)
            if ctx.plugin.authCookies { response.cookies.forEach { session.cookies[$0.name] = $0.value } }
            return response
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw EngineFailure.unavailable(error.localizedDescription)
        }
    }

    /// Every body passes the scrubber (ADR 0002): JSON by structure and content, text by content. Binary bodies are
    /// delivered only for media types that cannot carry readable credentials; everything else is withheld.
    private func reply(_ response: HTTPResponse, secrets: [String], extraKeys: [String]) -> JSON {
        let contentType = response.headers["content-type"]
        var object: [String: JSON] = [
            "status": .string("ok"), "http_status": .number(Double(response.status)),
            "content_type": contentType.map { .string($0) } ?? .null,
        ]
        var redactions = 0
        let body = response.body
        if body.isEmpty {
            object["body"] = .null
        } else if let json = Self.parseJSON(body, contentType: contentType) {
            let scrubbed = Scrubber.scrub(json: json, known: secrets, extraKeys: extraKeys)
            object["body"] = scrubbed.value
            redactions = scrubbed.count
        } else if let text = String(data: body, encoding: .utf8), Self.isTextual(contentType) {
            let scrubbed = Scrubber.scrub(text: text, known: secrets)
            object["body"] = .string(scrubbed.text)
            redactions = scrubbed.count
        } else if Self.isOpaqueMedia(contentType) {
            let cleaned = Self.redact(body, secrets: secrets)
            object["body"] = .null
            object["body_base64"] = .string(cleaned.base64EncodedString())
        } else {
            object["body"] = .null
            object["withheld"] = .string("Binärdaten (\(contentType ?? "ohne Typ"), \(body.count) Bytes) können Zugangsdaten enthalten und werden nicht weitergegeben.")
        }
        if redactions > 0 { object["redacted"] = .number(Double(redactions)) }
        return .object(object)
    }

    /// JSON by content type, or any body that parses as an object/array (servers mislabel JSON as text).
    static func parseJSON(_ body: Data, contentType: String?) -> JSON? {
        if contentType?.contains("json") == true { return JSON(data: body) }
        guard let first = body.first(where: { ![0x20, 0x09, 0x0A, 0x0D].contains($0) }), first == UInt8(ascii: "{") || first == UInt8(ascii: "[") else { return nil }
        return JSON(data: body)
    }

    static func isTextual(_ contentType: String?) -> Bool {
        guard let type = contentType?.lowercased() else { return true }
        return type.hasPrefix("text/") || type.contains("json") || type.contains("xml") || type.contains("yaml")
            || type.contains("javascript") || type.contains("x-www-form-urlencoded") || type.contains("csv")
    }

    /// Images, audio, video and fonts: delivered as base64. Archives, PDFs, octet streams are withheld.
    static func isOpaqueMedia(_ contentType: String?) -> Bool {
        guard let type = contentType?.lowercased() else { return false }
        return (type.hasPrefix("image/") && !type.contains("svg")) || type.hasPrefix("audio/") || type.hasPrefix("video/") || type.hasPrefix("font/")
    }

    // MARK: helpers

    private func context(_ entry: VaultEntry) throws -> Context {
        guard let plugin = plugins[entry.plugin] else { throw EngineFailure.notConfigured("unknown plugin \(entry.plugin)") }
        guard plugin.hasHTTP else { throw EngineFailure.notSupported }
        for field in plugin.fields where field.required && field.type != .passkey && value(field.key, entry, plugin) == nil {
            throw EngineFailure.notConfigured(field.key)
        }
        let rendered = try Template.render(plugin.base) { name in
            guard let value = value(name, entry, plugin) else { throw EngineFailure.notConfigured(name) }
            return value
        }
        guard let base = Routing.baseURL(rendered) else { throw EngineFailure.notConfigured("base URL must be https") }
        return Context(entry: entry, plugin: plugin, base: base)
    }

    private func value(_ key: String, _ entry: VaultEntry, _ plugin: Plugin) -> String? {
        if let value = entry.values[key], !value.isEmpty { return value }
        return plugin.field(key)?.defaultValue
    }

    private func isSet(_ key: String, _ ctx: Context) -> Bool {
        if ctx.plugin.field(key)?.type == .passkey { return ctx.entry.passkeys[key] != nil }
        return !(ctx.entry.values[key] ?? "").isEmpty
    }

    private func resolve(_ name: String, _ ctx: Context, _ vars: [String: JSON]) throws -> JSON {
        if name == "base" { return .string(ctx.base.absoluteString) }
        if let value = vars[name] { return value }
        guard let field = ctx.plugin.field(name), field.type != .passkey else { throw EngineFailure.loginFailed("unknown placeholder {\(name)}") }
        guard let value = value(name, ctx.entry, ctx.plugin) else { throw EngineFailure.notConfigured(name) }
        if field.type == .totp {
            guard let totp = TOTP.parse(value) else { throw EngineFailure.notConfigured(name) }
            return .string(totp.code(at: now()))
        }
        return .string(value)
    }

    private func render(_ template: String, _ ctx: Context, _ vars: [String: JSON]) throws -> String {
        try Template.render(template) { try resolve($0, ctx, vars).text }
    }

    private func cookieHeader(_ cookies: [String: String]) -> String {
        cookies.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: "; ")
    }

    /// Values that must never reach the agent: secret fields, TOTP seeds, session values, cookies.
    private func secrets(_ ctx: Context, _ session: Session) -> [String] {
        var values: [String] = []
        for field in ctx.plugin.fields where field.type.isSecret {
            guard let value = ctx.entry.values[field.key], !value.isEmpty else { continue }
            values.append(value)
            if field.type == .totp, let totp = TOTP.parse(value) { values.append(Base32.encode(totp.secret)) }
        }
        values += session.vars.values.map(\.text).filter { $0.count >= 12 }
        values += session.cookies.values.filter { $0.count >= 8 }
        return values.filter { $0.count >= 4 }
    }

    static func redact(_ data: Data, secrets: [String]) -> Data {
        var result = data
        let marker = Data("[redacted]".utf8)
        for secret in secrets.sorted(by: { $0.count > $1.count }) {
            let needle = Data(secret.utf8)
            while let range = result.range(of: needle) { result.replaceSubrange(range, with: marker) }
        }
        return result
    }

    static func extract(_ source: String, from response: HTTPResponse, cookies: [String: String]) -> JSON? {
        if source.hasPrefix("json:") {
            return JSON(data: response.body)?.value(at: String(source.dropFirst(5)))
        }
        if source.hasPrefix("header:") {
            return response.headers[String(source.dropFirst(7)).lowercased()].map { .string($0) }
        }
        if source.hasPrefix("cookie:") {
            let name = String(source.dropFirst(7))
            return (response.cookies.last { $0.name == name }?.value ?? cookies[name]).map { .string($0) }
        }
        if source.hasPrefix("regex:"), let regex = try? NSRegularExpression(pattern: String(source.dropFirst(6))) {
            let text = String(decoding: response.body, as: UTF8.self)
            guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) else { return nil }
            let group = match.numberOfRanges > 1 ? 1 : 0
            guard let range = Range(match.range(at: group), in: text) else { return nil }
            return .string(String(text[range]))
        }
        return nil
    }
}
