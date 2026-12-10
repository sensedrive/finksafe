import Foundation

public struct TemplateError: Error, CustomStringConvertible, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// `{name}` placeholders; `{{` and `}}` are literal braces.
public enum Template {
    public static func names(in template: String) -> [String] {
        var names: [String] = []
        _ = try? render(template) { name in
            names.append(name)
            return ""
        }
        return names
    }

    public static func render(_ template: String, _ resolve: (String) throws -> String) throws -> String {
        var output = ""
        var index = template.startIndex
        while index < template.endIndex {
            let character = template[index]
            let next = template.index(after: index)
            if character == "{", next < template.endIndex, template[next] == "{" {
                output.append("{")
                index = template.index(after: next)
            } else if character == "}", next < template.endIndex, template[next] == "}" {
                output.append("}")
                index = template.index(after: next)
            } else if character == "{" {
                guard let close = template[next...].firstIndex(of: "}") else { throw TemplateError("unclosed { in \"\(template)\"") }
                let name = String(template[next..<close])
                guard isName(name) else { throw TemplateError("invalid placeholder {\(name)}") }
                output += try resolve(name)
                index = template.index(after: close)
            } else {
                output.append(character)
                index = next
            }
        }
        return output
    }

    /// A string that is exactly "{name}" inserts the raw value; other strings render as text.
    public static func render(json template: JSON, _ resolve: (String) throws -> JSON) throws -> JSON {
        switch template {
        case .string(let text):
            if let name = soleName(text) { return try resolve(name) }
            return .string(try render(text) { try resolve($0).text })
        case .array(let values):
            return .array(try values.map { try render(json: $0, resolve) })
        case .object(let values):
            return .object(try values.mapValues { try render(json: $0, resolve) })
        default:
            return template
        }
    }

    public static func names(in json: JSON) -> [String] {
        switch json {
        case .string(let text): names(in: text)
        case .array(let values): values.flatMap { names(in: $0) }
        case .object(let values): values.values.flatMap { names(in: $0) }
        default: []
        }
    }

    static func soleName(_ text: String) -> String? {
        guard text.hasPrefix("{"), text.hasSuffix("}"), !text.hasPrefix("{{"), text.count > 2 else { return nil }
        let name = String(text.dropFirst().dropLast())
        return isName(name) ? name : nil
    }

    static func isName(_ name: String) -> Bool {
        !name.isEmpty && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
    }
}
