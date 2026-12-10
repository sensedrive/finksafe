import Foundation

/// Sendable JSON value used for plugin templates and extracted session values.
public indirect enum JSON: Sendable, Equatable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSON])
    case object([String: JSON])

    public init(any value: Any?) {
        switch value {
        case nil, is NSNull: self = .null
        case let number as NSNumber where CFGetTypeID(number) == CFBooleanGetTypeID(): self = .bool(number.boolValue)
        case let number as NSNumber: self = .number(number.doubleValue)
        case let string as String: self = .string(string)
        case let array as [Any]: self = .array(array.map { JSON(any: $0) })
        case let object as [String: Any]: self = .object(object.mapValues { JSON(any: $0) })
        default: self = .null
        }
    }

    public init?(data: Data) {
        guard let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else { return nil }
        self.init(any: value)
    }

    public var any: Any {
        switch self {
        case .null: NSNull()
        case .bool(let value): value
        case .number(let value): (value.rounded() == value && abs(value) < 1e15) ? Int(value) as Any : value as Any
        case .string(let value): value
        case .array(let values): values.map(\.any)
        case .object(let values): values.mapValues(\.any)
        }
    }

    public func data() -> Data {
        (try? JSONSerialization.data(withJSONObject: any, options: [.fragmentsAllowed, .sortedKeys])) ?? Data("null".utf8)
    }

    /// Text form used inside string templates.
    public var text: String {
        switch self {
        case .null: ""
        case .bool(let value): value ? "true" : "false"
        case .number: String(decoding: data(), as: UTF8.self)
        case .string(let value): value
        case .array, .object: String(decoding: data(), as: UTF8.self)
        }
    }

    public subscript(key: String) -> JSON? {
        if case .object(let values) = self { return values[key] }
        return nil
    }

    /// Dotted path: "data.access_token", "items.0.id"; empty = self.
    public func value(at path: String) -> JSON? {
        guard !path.isEmpty, path != "." else { return self }
        var current: JSON? = self
        for part in path.split(separator: ".").map(String.init) {
            switch current {
            case .object(let values): current = values[part]
            case .array(let values):
                guard let index = Int(part), values.indices.contains(index) else { return nil }
                current = values[index]
            default: return nil
            }
        }
        return current
    }
}

public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ text: String) -> Data? {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64.append("=") }
        return Data(base64Encoded: base64)
    }
}
