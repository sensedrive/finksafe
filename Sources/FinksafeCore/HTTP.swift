import Foundation
#if canImport(FoundationNetworking)
// URLRequest and friends live here on Linux; re-exported for the broker, tools and tests.
@_exported import FoundationNetworking
#endif

public struct HTTPResponse: Sendable {
    public let status: Int
    /// Header names lowercased; repeated headers joined by ", " (except Set-Cookie, see `cookies`).
    public let headers: [String: String]
    public let cookies: [(name: String, value: String)]
    public let body: Data

    public init(status: Int, headers: [String: String] = [:], cookies: [(name: String, value: String)] = [], body: Data = Data()) {
        self.status = status
        self.headers = Dictionary(headers.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
        self.cookies = cookies
        self.body = body
    }
}

public protocol HTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> HTTPResponse
}

/// HTTP without redirects, cookie storage, caches, credential storage or proxies.
/// Cookies are handled explicitly by the plugin engine per entry.
public final class HardenedHTTP: HTTPTransport, @unchecked Sendable {
    private let session: URLSession

    public init(timeout: TimeInterval) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        #if os(Linux)
        // No proxy switch in FoundationNetworking; the broker clears the proxy environment of libcurl at start.
        #else
        configuration.waitsForConnectivity = false
        configuration.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: false,
            kCFNetworkProxiesHTTPSEnable as String: false,
        ]
        #endif
        session = URLSession(configuration: configuration, delegate: RedirectBlocker(), delegateQueue: nil)
    }

    public func send(_ request: URLRequest) async throws -> HTTPResponse {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, let url = http.url else { throw URLError(.badServerResponse) }
        var headers: [String: String] = [:]
        for (key, value) in http.allHeaderFields {
            if let key = key as? String, let value = value as? String { headers[key] = value }
        }
        let cookies = HTTPCookie.cookies(withResponseHeaderFields: headers, for: url).map { (name: $0.name, value: $0.value) }
        return HTTPResponse(status: http.statusCode, headers: headers, cookies: cookies, body: data)
    }
}

private final class RedirectBlocker: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
