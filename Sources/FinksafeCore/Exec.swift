import Crypto
import Foundation

/// Failure of an exec request; `code` is the status the agent gets (docs/adr/0006). `detail` never holds secret values.
public struct ExecError: Error, Equatable, CustomStringConvertible {
    public let code: String
    public let detail: String

    public init(_ code: String, _ detail: String = "") {
        self.code = code
        self.detail = detail
    }

    public var description: String { detail.isEmpty ? code : "\(code): \(detail)" }

    public static func toolMissing(_ detail: String) -> ExecError { ExecError("tool_missing", detail) }
    public static func secretInArguments(_ detail: String) -> ExecError { ExecError("secret_in_arguments", detail) }
    public static func unknownField(_ detail: String) -> ExecError { ExecError("unknown_field", detail) }
    public static func invalidRequest(_ detail: String) -> ExecError { ExecError("invalid_request", detail) }
    public static func cwdMissing(_ detail: String) -> ExecError { ExecError("cwd_missing", detail) }
    public static func spawnFailed(_ detail: String) -> ExecError { ExecError("spawn_failed", detail) }
    /// Ended from outside (Not-Aus) before it finished; there is no result.
    public static let stopped = ExecError("stopped")
}

/// What the agent asks for. Templates: `{{field}}`, `{{files.NAME}}` (see `CommandPlanner`).
public struct ExecRequest: Sendable, Equatable {
    public static let defaultTimeout = 120.0
    public static let timeoutRange = 1.0...600.0

    public var tool: String?
    public var argv: [String]
    public var env: [String: String]
    public var stdin: String?
    public var files: [String: String]
    public var cwd: String?
    /// Non-secret data for stdin; conflicts with a stdin template.
    public var input: String?
    public var timeout: Double

    public init(tool: String? = nil, argv: [String], env: [String: String] = [:], stdin: String? = nil, files: [String: String] = [:],
                cwd: String? = nil, input: String? = nil, timeout: Double = ExecRequest.defaultTimeout) {
        self.tool = tool
        self.argv = argv
        self.env = env
        self.stdin = stdin
        self.files = files
        self.cwd = cwd
        self.input = input
        self.timeout = timeout
    }

    /// Request op fields: `tool, argv, env, stdin, files, cwd, input, timeout_seconds`. Other keys are ignored.
    public init(json: JSON) throws {
        func string(_ key: String) throws -> String? {
            switch json[key] {
            case nil, .null?: return nil
            case .string(let value)?: return value
            default: throw ExecError.invalidRequest("\(key) must be a string")
            }
        }
        func strings(_ key: String) throws -> [String: String] {
            switch json[key] {
            case nil, .null?: return [:]
            case .object(let object)?:
                return try object.mapValues {
                    guard case .string(let value) = $0 else { throw ExecError.invalidRequest("\(key) values must be strings") }
                    return value
                }
            default: throw ExecError.invalidRequest("\(key) must be an object")
            }
        }
        guard case .array(let items)? = json["argv"] else { throw ExecError.invalidRequest("argv must be a list of strings") }
        let argv: [String] = try items.map {
            guard case .string(let value) = $0 else { throw ExecError.invalidRequest("argv must be a list of strings") }
            return value
        }
        var timeout = Self.defaultTimeout
        switch json["timeout_seconds"] {
        case nil, .null?: break
        case .number(let value)?: timeout = value
        default: throw ExecError.invalidRequest("timeout_seconds must be a number")
        }
        self.init(tool: try string("tool"), argv: argv, env: try strings("env"), stdin: try string("stdin"), files: try strings("files"),
                  cwd: try string("cwd"), input: try string("input"), timeout: timeout)
    }
}

/// The command as the human approves it: templates as the agent sent them, merged with the tool profile's defaults.
public struct CommandSpec: Sendable, Codable, Equatable, Hashable {
    public var tool: String? { didSet { update() } }
    public var argv: [String] { didSet { update() } }
    public var env: [String: String] { didSet { update() } }
    public var stdin: String? { didSet { update() } }
    public var files: [String: String] { didSet { update() } }
    public var cwd: String? { didSet { update() } }
    /// Hex SHA-256 of the canonical JSON (sorted keys, fixed escaping) of all fields above; identifies remembered commands.
    public private(set) var fingerprint: String = ""

    public init(tool: String? = nil, argv: [String], env: [String: String] = [:], stdin: String? = nil, files: [String: String] = [:], cwd: String? = nil) {
        self.tool = tool
        self.argv = argv
        self.env = env
        self.stdin = stdin
        self.files = files
        self.cwd = cwd
        update()
    }

    private enum CodingKeys: String, CodingKey { case tool, argv, env, stdin, files, cwd, fingerprint }

    /// The stored fingerprint is recomputed, never trusted.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            tool: try container.decodeIfPresent(String.self, forKey: .tool),
            argv: try container.decode([String].self, forKey: .argv),
            env: try container.decodeIfPresent([String: String].self, forKey: .env) ?? [:],
            stdin: try container.decodeIfPresent(String.self, forKey: .stdin),
            files: try container.decodeIfPresent([String: String].self, forKey: .files) ?? [:],
            cwd: try container.decodeIfPresent(String.self, forKey: .cwd)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(tool, forKey: .tool)
        try container.encode(argv, forKey: .argv)
        try container.encode(env, forKey: .env)
        try container.encodeIfPresent(stdin, forKey: .stdin)
        try container.encode(files, forKey: .files)
        try container.encodeIfPresent(cwd, forKey: .cwd)
        try container.encode(fingerprint, forKey: .fingerprint)
    }

    private mutating func update() {
        fingerprint = SHA256.hash(data: Data(canonical.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Same bytes on every platform: keys sorted by UTF-8, strings escaped by one fixed rule.
    var canonical: String {
        func quote(_ text: String) -> String {
            var out = "\""
            for scalar in text.unicodeScalars {
                switch scalar {
                case "\"": out += "\\\""
                case "\\": out += "\\\\"
                case _ where scalar.value < 0x20: out += String(format: "\\u%04x", scalar.value)
                default: out.unicodeScalars.append(scalar)
                }
            }
            return out + "\""
        }
        func optional(_ text: String?) -> String { text.map(quote) ?? "null" }
        func object(_ values: [String: String]) -> String {
            let keys = values.keys.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
            return "{" + keys.map { quote($0) + ":" + quote(values[$0]!) }.joined(separator: ",") + "}"
        }
        return "{\"argv\":[" + argv.map(quote).joined(separator: ",") + "],\"cwd\":" + optional(cwd) + ",\"env\":" + object(env)
            + ",\"files\":" + object(files) + ",\"stdin\":" + optional(stdin) + ",\"tool\":" + optional(tool) + "}"
    }
}

/// A warning shown in every approval of the command; `text` is German.
public struct CommandRisk: Sendable, Codable, Equatable {
    public let code: String
    public let text: String

    public init(code: String, text: String) {
        self.code = code
        self.text = text
    }
}

/// A command a human approved with „merken“; part of the entry and synced with it.
public struct RememberedCommand: Codable, Sendable, Equatable {
    /// The spec's fingerprint.
    public let id: String
    public let spec: CommandSpec
    public let created: Date
    public var lastUsed: Date?
    public var uses: Int

    public init(id: String, spec: CommandSpec, created: Date, lastUsed: Date? = nil, uses: Int = 0) {
        self.id = id
        self.spec = spec
        self.created = created
        self.lastUsed = lastUsed
        self.uses = uses
    }
}

public struct ExecResult: Sendable, Equatable {
    /// nil when the command was stopped (timeout); 128 + signal when a signal ended it.
    public var exitCode: Int32?
    public var stdout: String
    public var stderr: String
    /// A stream exceeded `CommandRunner.outputCap`; the rest was discarded.
    public var truncated: Bool
    /// Number of redactions in both streams.
    public var redacted: Int
    public var timedOut: Bool
    public var durationMs: Int
    /// Binary output was replaced by a note (cannot be scrubbed reliably).
    public var withheld: Bool

    public init(exitCode: Int32?, stdout: String, stderr: String, truncated: Bool, redacted: Int, timedOut: Bool, durationMs: Int, withheld: Bool) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.truncated = truncated
        self.redacted = redacted
        self.timedOut = timedOut
        self.durationMs = durationMs
        self.withheld = withheld
    }

    /// Reply of the `exec` op.
    public var reply: JSON {
        .object([
            "status": .string("ok"), "exit_code": exitCode.map { .number(Double($0)) } ?? .null,
            "stdout": .string(stdout), "stderr": .string(stderr), "truncated": .bool(truncated), "redacted": .number(Double(redacted)),
            "timed_out": .bool(timedOut), "duration_ms": .number(Double(durationMs)), "withheld": .bool(withheld),
        ])
    }
}

/// `{{field}}` = entry field, `{{files.NAME}}` = path of a temp file. Anything else in double braces (`{{.Name}}`,
/// `{{json .}}` of docker/kubectl format strings) stays literal text.
enum ExecTemplate {
    enum Part: Equatable {
        case text(String)
        case field(String)
        case file(String)
    }

    static func isFileName(_ name: String) -> Bool { name.count <= 40 && Template.isName(name) }

    static func parse(_ template: String) -> [Part] {
        var parts: [Part] = []
        var text = ""
        var index = template.startIndex
        while index < template.endIndex {
            if template[index...].hasPrefix("{{"),
               let close = template.range(of: "}}", range: template.index(index, offsetBy: 2)..<template.endIndex) {
                let inner = template[template.index(index, offsetBy: 2)..<close.lowerBound].trimmingCharacters(in: .whitespaces)
                var part: Part?
                if inner.hasPrefix("files."), isFileName(String(inner.dropFirst(6))) {
                    part = .file(String(inner.dropFirst(6)))
                } else if Template.isName(inner) {
                    part = .field(inner)
                }
                if let part {
                    if !text.isEmpty { parts.append(.text(text)) }
                    text = ""
                    parts.append(part)
                    index = close.upperBound
                    continue
                }
            }
            text.append(template[index])
            index = template.index(after: index)
        }
        if !text.isEmpty { parts.append(.text(text)) }
        return parts
    }

    static func hasPlaceholders(_ template: String) -> Bool {
        parse(template).contains { if case .text = $0 { false } else { true } }
    }

    static func render(_ template: String, field: (String) throws -> String, file: (String) throws -> String) rethrows -> String {
        try parse(template).map { part in
            switch part {
            case .text(let text): text
            case .field(let name): try field(name)
            case .file(let name): try file(name)
            }
        }.joined()
    }
}
