import Foundation

public enum FieldType: String, Sendable, CaseIterable {
    case text, url, secret, totp, passkey

    /// Secret/totp values never leave the broker; passkeys live separately in the entry.
    public var isSecret: Bool { self == .secret || self == .totp }
}

public struct PluginField: Sendable, Equatable {
    public let key: String
    public let label: String
    public let type: FieldType
    public let required: Bool
    public let defaultValue: String?
    public let example: String?
    public let help: String?
    /// Multi-line value (private key, kubeconfig): the apps show a text area instead of a single line.
    public let multiline: Bool
}

public struct PluginStep: Sendable {
    public enum Kind: Sendable {
        case http(method: String, url: String, headers: [String: String], json: JSON?, form: [String: String]?, expect: [Int]?, extract: [String: String])
        case passkeyAssert(field: String, options: String, as: String)
        case passkeyCreate(field: String, options: String, as: String)
    }

    public let name: String
    public let when: String?
    public let unless: String?
    public let kind: Kind
}

public struct PluginCheck: Sendable {
    public let method: String
    public let path: String
    public let query: [String: String]
    public let success: [Int]
    public let invalid: [Int]
}

public struct Plugin: Sendable {
    public let id: String
    public let name: String
    public let description: String
    public let fields: [PluginField]
    /// Empty for plugins without HTTP (credentials only for commands, docs/adr/0006): no routes, no check.
    public let base: String
    public let allow: [String]
    public let sessionTTL: Double?
    public let sessionExpiresAt: String?
    public let login: [PluginStep]
    public let authHeaders: [String: String]
    public let authQuery: [String: String]
    public let authCookies: Bool
    public let check: PluginCheck?
    public let passkeyRegistration: [PluginStep]
    /// Extra response keys whose values never reach the agent, on top of the built-in credential keys (ADR 0002).
    public let redactKeys: [String]

    public func field(_ key: String) -> PluginField? { fields.first { $0.key == key } }

    public var hasHTTP: Bool { !base.isEmpty }

    public var summary: [String: Any] {
        [
            "id": id, "name": name, "description": description,
            "base": hasHTTP ? base : NSNull(), "http": hasHTTP,
            "has_check": check != nil || !login.isEmpty,
            "passkey_registration": !passkeyRegistration.isEmpty,
            "fields": fields.map { field -> [String: Any] in
                [
                    "key": field.key, "label": field.label, "type": field.type.rawValue, "required": field.required,
                    "default": field.defaultValue ?? NSNull(), "example": field.example ?? NSNull(), "help": field.help ?? NSNull(),
                    "multiline": field.multiline,
                ]
            },
        ]
    }
}

public struct PluginError: Error, CustomStringConvertible {
    public let file: String
    public let message: String
    public var description: String { "\(file): \(message)" }
}

public enum PluginLoader {
    public static let methods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE"]

    /// Loads every `*.json` directly in `directory`. Later directories override earlier ids.
    public static func load(directories: [URL]) throws -> [String: Plugin] {
        var plugins: [String: Plugin] = [:]
        for directory in directories {
            let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
            for file in files.filter({ $0.pathExtension == "json" }).sorted(by: { $0.path < $1.path }) {
                let plugin = try parse(Data(contentsOf: file), file: file.lastPathComponent)
                plugins[plugin.id] = plugin
            }
        }
        return plugins
    }

    public static func parse(_ data: Data, file: String) throws -> Plugin {
        func fail(_ message: String) -> PluginError { PluginError(file: file, message: message) }
        guard case .object(let root)? = JSON(data: data) else { throw fail("not a JSON object") }

        func string(_ object: [String: JSON], _ key: String, required: Bool = true) throws -> String? {
            switch object[key] {
            case .string(let value)?: return value
            case nil, .null?: if required { throw fail("missing \"\(key)\"") } else { return nil }
            default: throw fail("\"\(key)\" must be a string")
            }
        }
        func strings(_ value: JSON?, _ what: String) throws -> [String: String] {
            guard let value else { return [:] }
            guard case .object(let object) = value else { throw fail("\(what) must be an object") }
            return try object.mapValues {
                guard case .string(let text) = $0 else { throw fail("\(what) values must be strings") }
                return text
            }
        }
        func ints(_ value: JSON?, _ what: String) throws -> [Int]? {
            guard let value else { return nil }
            guard case .array(let values) = value else { throw fail("\(what) must be an array of status codes") }
            return try values.map {
                guard case .number(let number) = $0 else { throw fail("\(what) must contain numbers") }
                return Int(number)
            }
        }

        guard let id = try string(root, "id"), id.range(of: "^[a-z0-9-]{1,40}$", options: .regularExpression) != nil else {
            throw fail("id must match [a-z0-9-]{1,40}")
        }
        guard case .array(let rawFields)? = root["fields"] else { throw fail("missing \"fields\"") }
        let fields: [PluginField] = try rawFields.map { raw in
            guard case .object(let object) = raw, let key = try string(object, "key"),
                  Template.isName(key), key != "base" else { throw fail("field needs a valid \"key\"") }
            guard let type = FieldType(rawValue: try string(object, "type") ?? "") else { throw fail("field \(key): unknown type") }
            var required = false
            if case .bool(let value)? = object["required"] { required = value }
            var multiline = false
            if case .bool(let value)? = object["multiline"] { multiline = value }
            if multiline, type != .text, type != .secret { throw fail("field \(key): multiline only for text or secret") }
            return PluginField(
                key: key, label: try string(object, "label", required: false) ?? key, type: type, required: required,
                defaultValue: try string(object, "default", required: false), example: try string(object, "example", required: false),
                help: try string(object, "help", required: false), multiline: multiline
            )
        }
        guard Set(fields.map(\.key)).count == fields.count else { throw fail("duplicate field keys") }
        let fieldTypes = Dictionary(uniqueKeysWithValues: fields.map { ($0.key, $0.type) })

        func steps(_ key: String) throws -> [PluginStep] {
            guard let value = root[key] else { return [] }
            guard case .array(let rawSteps) = value else { throw fail("\"\(key)\" must be an array") }
            return try rawSteps.enumerated().map { index, raw in
                guard case .object(let object) = raw else { throw fail("\(key)[\(index)] must be an object") }
                let name = try string(object, "name", required: false) ?? "\(key)[\(index)]"
                let when = try string(object, "when", required: false)
                let unless = try string(object, "unless", required: false)
                for condition in [when, unless].compactMap({ $0 }) where fieldTypes[condition] == nil {
                    throw fail("\(name): when/unless refers to unknown field \(condition)")
                }
                for passkeyKey in ["passkey_assert", "passkey_create"] {
                    guard case .object(let spec)? = object[passkeyKey] else { continue }
                    guard let field = try string(spec, "field"), fieldTypes[field] == .passkey else {
                        throw fail("\(name): \(passkeyKey).field must be a passkey field")
                    }
                    guard let options = try string(spec, "options"), let alias = try string(object, "as"), Template.isName(alias) else {
                        throw fail("\(name): \(passkeyKey) needs options and \"as\"")
                    }
                    if passkeyKey == "passkey_create", key != "passkey_registration" {
                        throw fail("\(name): passkey_create only in passkey_registration")
                    }
                    let kind: PluginStep.Kind = passkeyKey == "passkey_assert"
                        ? .passkeyAssert(field: field, options: options, as: alias)
                        : .passkeyCreate(field: field, options: options, as: alias)
                    return PluginStep(name: name, when: when, unless: unless, kind: kind)
                }
                guard let method = try string(object, "method")?.uppercased(), methods.contains(method) else {
                    throw fail("\(name): method must be one of \(methods.sorted())")
                }
                guard let url = try string(object, "url") else { throw fail("\(name): missing url") }
                if object["json"] != nil, object["form"] != nil { throw fail("\(name): use json or form, not both") }
                let extract = try strings(object["extract"], "\(name).extract")
                for (alias, source) in extract {
                    guard Template.isName(alias) else { throw fail("\(name): invalid extract name \(alias)") }
                    guard ["json:", "header:", "cookie:", "regex:"].contains(where: { source.hasPrefix($0) }) else {
                        throw fail("\(name): extract \(alias) must start with json:, header:, cookie: or regex:")
                    }
                    if source.hasPrefix("regex:"), (try? NSRegularExpression(pattern: String(source.dropFirst(6)))) == nil {
                        throw fail("\(name): invalid regex for \(alias)")
                    }
                }
                return PluginStep(name: name, when: when, unless: unless, kind: .http(
                    method: method, url: url, headers: try strings(object["headers"], "\(name).headers"),
                    json: object["json"], form: object["form"] == nil ? nil : try strings(object["form"], "\(name).form"),
                    expect: try ints(object["expect"], "\(name).expect"), extract: extract
                ))
            }
        }

        var check: PluginCheck?
        if case .object(let object)? = root["check"] {
            guard let method = try string(object, "method")?.uppercased(), methods.contains(method),
                  let path = try string(object, "path") else { throw fail("check needs method and path") }
            check = PluginCheck(
                method: method, path: path, query: try strings(object["query"], "check.query"),
                success: try ints(object["success"], "check.success") ?? [200],
                invalid: try ints(object["invalid"], "check.invalid") ?? [401, 403]
            )
        }
        var auth: [String: JSON] = [:]
        if case .object(let object)? = root["auth"] { auth = object }
        var cookies = false
        if case .bool(let value)? = auth["cookies"] { cookies = value }
        var ttl: Double?
        var expiresAt: String?
        if case .object(let session)? = root["session"] {
            if case .number(let value)? = session["ttl"] { ttl = value }
            expiresAt = try string(session, "expires_at", required: false)
        }
        let base = try string(root, "base", required: false) ?? ""
        var allow: [String] = []
        if base.isEmpty {
            // Credentials for commands only: nothing that would talk HTTP.
            for key in ["allow", "login", "auth", "check", "session", "passkey_registration"] where root[key] != nil {
                throw fail("\"\(key)\" needs \"base\" (plugin without HTTP)")
            }
        } else {
            guard case .array(let allowValues)? = root["allow"], !allowValues.isEmpty else { throw fail("missing \"allow\" (paths the agent may reach)") }
            allow = try allowValues.map {
                guard case .string(let glob) = $0, glob.hasPrefix("/") else { throw fail("allow entries must be paths starting with /") }
                return glob
            }
        }
        var redactKeys: [String] = []
        if let value = root["redact_keys"] {
            guard case .array(let items) = value else { throw fail("\"redact_keys\" must be a list of key names") }
            redactKeys = try items.map {
                guard case .string(let key) = $0, !Scrubber.normalize(key).isEmpty else { throw fail("\"redact_keys\" must be a list of key names") }
                return key
            }
        }

        let plugin = Plugin(
            id: id, name: try string(root, "name") ?? id, description: try string(root, "description", required: false) ?? "",
            fields: fields, base: base, allow: allow,
            sessionTTL: ttl, sessionExpiresAt: expiresAt, login: try steps("login"),
            authHeaders: try strings(auth["headers"], "auth.headers"), authQuery: try strings(auth["query"], "auth.query"),
            authCookies: cookies, check: check, passkeyRegistration: try steps("passkey_registration"), redactKeys: redactKeys
        )
        try validateNames(plugin, fail: fail)
        return plugin
    }

    /// Every placeholder must be a field, `base`, or produced by an earlier step.
    private static func validateNames(_ plugin: Plugin, fail: (String) -> PluginError) throws {
        let fieldNames = Set(plugin.fields.filter { $0.type != .passkey }.map(\.key)).union(["base"])
        func produced(by steps: [PluginStep]) -> Set<String> {
            steps.reduce(into: Set<String>()) { names, step in
                switch step.kind {
                case .http(_, _, _, _, _, _, let extract): names.formUnion(extract.keys)
                case .passkeyAssert(_, _, let alias), .passkeyCreate(_, _, let alias): names.insert(alias)
                }
            }
        }
        func check(_ steps: [PluginStep], known initial: Set<String>) throws -> Set<String> {
            var known = initial
            for step in steps {
                var used: [String] = []
                switch step.kind {
                case .http(_, let url, let headers, let json, let form, _, let extract):
                    used = Template.names(in: url) + headers.values.flatMap { Template.names(in: $0) }
                        + (json.map { Template.names(in: $0) } ?? []) + (form?.values.flatMap { Template.names(in: $0) } ?? [])
                    for name in used where !known.contains(name) { throw fail("\(step.name): unknown placeholder {\(name)}") }
                    known.formUnion(extract.keys)
                case .passkeyAssert(_, let options, let alias), .passkeyCreate(_, let options, let alias):
                    used = Template.names(in: options)
                    for name in used where !known.contains(name) { throw fail("\(step.name): unknown placeholder {\(name)}") }
                    known.insert(alias)
                }
            }
            return known
        }
        for name in Template.names(in: plugin.base) where !fieldNames.contains(name) || name == "base" {
            throw fail("base: unknown placeholder {\(name)}")
        }
        let afterLogin = try check(plugin.login, known: fieldNames)
        _ = try check(plugin.passkeyRegistration, known: afterLogin)
        let sessionNames = fieldNames.union(produced(by: plugin.login))
        let templates = Array(plugin.authHeaders.values) + Array(plugin.authQuery.values)
            + [plugin.sessionExpiresAt].compactMap { $0 } + [plugin.check?.path].compactMap { $0 } + Array(plugin.check?.query.values ?? [:].values)
        for template in templates {
            for name in Template.names(in: template) where !sessionNames.contains(name) {
                throw fail("unknown placeholder {\(name)} in auth/check/session")
            }
        }
    }
}
