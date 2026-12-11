import Foundation

/// One validated agent request for an entry. Where it may go is decided by the entry's plugin.
public struct RoutedRequest: Sendable {
    public static let maxBodyBytes = 5 * 1024 * 1024

    public let method: String
    public let path: String
    public let query: [URLQueryItem]
    public let body: Data?
    public let contentType: String?

    /// nil: invalid request, nothing is sent.
    public init?(json: JSON) {
        guard case .string(let rawMethod)? = json["method"], case .string(let path)? = json["path"] else { return nil }
        let method = rawMethod.uppercased()
        guard PluginLoader.methods.contains(method), Routing.isValidPath(path), let query = Routing.queryItems(json["query"]) else {
            return nil
        }
        var body: Data?
        var contentType: String?
        if case .object(let raw)? = json["raw"] {
            guard case .string(let type)? = raw["content_type"], !type.contains("\r"), !type.contains("\n"),
                  case .string(let base64)? = raw["base64"], let data = Data(base64Encoded: base64) else { return nil }
            body = data
            contentType = type
        } else if let value = json["body"], value != .null {
            body = value.data()
            contentType = "application/json"
        }
        guard (body?.count ?? 0) <= Self.maxBodyBytes else { return nil }
        self.method = method
        self.path = path
        self.query = query
        self.body = body
        self.contentType = contentType
    }

    public init(method: String, path: String, query: [URLQueryItem] = [], body: Data? = nil, contentType: String? = nil) {
        self.method = method
        self.path = path
        self.query = query
        self.body = body
        self.contentType = contentType
    }
}

public enum Routing {
    private static let pathCharacters = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~@*:,=+!$'")
    private static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")

    public static func isValidPath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), path.count <= 1024 else { return false }
        if path == "/" { return true }
        // Ein einzelner Schrägstrich am Ende ist erlaubt: manche APIs (Sentry,
        // Django REST) kennen ihre Routen nur so. Leere Segmente mitten im Pfad
        // und doppelte Schrägstriche am Ende bleiben verboten.
        guard !path.hasSuffix("//") else { return false }
        let trimmed = path.hasSuffix("/") ? path.dropLast() : Substring(path)
        let segments = trimmed.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
        return segments.allSatisfy { segment in
            !segment.isEmpty && segment != "." && segment != ".." && segment.allSatisfy(pathCharacters.contains)
        }
    }

    /// `*` = one segment, `**` = any number of segments (also none).
    public static func matches(glob: String, path: String) -> Bool {
        func split(_ text: String) -> [Substring] { text.split(separator: "/", omittingEmptySubsequences: true) }
        func match(_ pattern: ArraySlice<Substring>, _ parts: ArraySlice<Substring>) -> Bool {
            guard let first = pattern.first else { return parts.isEmpty }
            if first == "**" {
                let rest = pattern.dropFirst()
                return (parts.startIndex...parts.endIndex).contains { match(rest, parts[$0...]) }
            }
            guard let part = parts.first, first == "*" || first == part else { return false }
            return match(pattern.dropFirst(), parts.dropFirst())
        }
        return match(ArraySlice(split(glob)), ArraySlice(split(path)))
    }

    /// Rendered plugin base: absolute https URL (http only for localhost/127.0.0.1), no query, fragment or credentials.
    public static func baseURL(_ text: String) -> URL? {
        let trimmed = text.hasSuffix("/") ? String(text.dropLast()) : text
        guard let components = URLComponents(string: trimmed), let host = components.host, !host.isEmpty,
              components.query == nil, components.fragment == nil, components.user == nil, components.password == nil,
              let scheme = components.scheme?.lowercased() else { return nil }
        let loopback = host == "localhost" || host == "127.0.0.1" || host == "::1"
        guard scheme == "https" || (scheme == "http" && loopback) else { return nil }
        return components.url
    }

    public static func sameOrigin(_ lhs: URL, _ rhs: URL) -> Bool {
        lhs.scheme?.lowercased() == rhs.scheme?.lowercased() && lhs.host?.lowercased() == rhs.host?.lowercased() && lhs.port == rhs.port
    }

    public static func origin(_ url: URL) -> String {
        var origin = "\(url.scheme ?? "https")://\(url.host ?? "")"
        if let port = url.port { origin += ":\(port)" }
        return origin
    }

    /// base + path (+ query); nil if the result would leave the base.
    public static func url(base: URL, path: String, query: [URLQueryItem]) -> URL? {
        guard var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else { return nil }
        let basePath = components.percentEncodedPath.hasSuffix("/") ? String(components.percentEncodedPath.dropLast()) : components.percentEncodedPath
        components.percentEncodedPath = basePath + (path == "/" && !basePath.isEmpty ? "" : path)
        if !query.isEmpty {
            components.percentEncodedQuery = query.map { "\(encode($0.name))=\(encode($0.value ?? ""))" }.joined(separator: "&")
        }
        guard let url = components.url, sameOrigin(url, base), url.path.hasPrefix(base.path) else { return nil }
        return url
    }

    public static func queryItems(_ value: JSON?) -> [URLQueryItem]? {
        guard let value, value != .null else { return [] }
        guard case .object(let object) = value else { return nil }
        var items: [URLQueryItem] = []
        for key in object.keys.sorted() {
            guard (1...128).contains(key.count), key.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "_.-[]".contains($0)) }) else { return nil }
            let values: [JSON] = if case .array(let list)? = object[key] { list } else { [object[key] ?? .null] }
            for element in values {
                switch element {
                case .string(let text) where text.count <= 4096: items.append(URLQueryItem(name: key, value: text))
                case .number, .bool: items.append(URLQueryItem(name: key, value: element.text))
                default: return nil
                }
            }
        }
        return items
    }

    public static func encode(_ text: String) -> String {
        text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? ""
    }
}
