import CryptoKit
import Foundation
import Security

/// Semantic-ish version: numeric dot-separated parts, optional leading "v".
public struct AppVersion: Comparable, Sendable, CustomStringConvertible {
    public let parts: [Int]

    public init?(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespaces).drop { $0 == "v" || $0 == "V" }
        let parts = trimmed.split(separator: ".").map { Int($0) }
        guard !parts.isEmpty, parts.count <= 4, parts.allSatisfy({ $0 != nil && $0! >= 0 }) else { return nil }
        self.parts = parts.compactMap { $0 }
    }

    public var description: String { parts.map(String.init).joined(separator: ".") }

    public static func < (lhs: AppVersion, rhs: AppVersion) -> Bool {
        for index in 0..<max(lhs.parts.count, rhs.parts.count) {
            let left = index < lhs.parts.count ? lhs.parts[index] : 0
            let right = index < rhs.parts.count ? rhs.parts[index] : 0
            if left != right { return left < right }
        }
        return false
    }

    public static func == (lhs: AppVersion, rhs: AppVersion) -> Bool { !(lhs < rhs) && !(rhs < lhs) }
}

public struct ReleaseInfo: Sendable, Equatable {
    public let version: AppVersion
    public let tag: String
    public let name: String
    public let notes: String
    public let pageURL: URL
    public let archiveURL: URL
    public let archiveName: String
    public let checksumURL: URL?
    public let published: Date?
}

public struct UpdateError: Error, CustomStringConvertible, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// Reads the latest GitHub release of a repository.
public enum ReleaseFeed {
    /// Release asset of the app: `Finksafe-<version>.zip`, optional checksum `Finksafe-<version>.zip.sha256`.
    public static func parse(_ data: Data) -> ReleaseInfo? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              object["draft"] as? Bool != true, object["prerelease"] as? Bool != true,
              let tag = object["tag_name"] as? String, let version = AppVersion(tag),
              let page = (object["html_url"] as? String).flatMap(URL.init(string:)),
              let assets = object["assets"] as? [[String: Any]] else { return nil }
        func url(_ asset: [String: Any]) -> URL? { (asset["browser_download_url"] as? String).flatMap(URL.init(string:)) }
        guard let archive = assets.first(where: { ($0["name"] as? String).map { $0.hasPrefix("Finksafe-") && $0.hasSuffix(".zip") } ?? false }),
              let archiveName = archive["name"] as? String, let archiveURL = url(archive), archiveURL.scheme == "https" else { return nil }
        let checksum = assets.first { $0["name"] as? String == archiveName + ".sha256" }.flatMap(url)
        let published = (object["published_at"] as? String).flatMap { ISO8601DateFormatter().date(from: $0) }
        return ReleaseInfo(
            version: version, tag: tag, name: (object["name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? tag,
            notes: object["body"] as? String ?? "", pageURL: page, archiveURL: archiveURL, archiveName: archiveName,
            checksumURL: checksum, published: published
        )
    }

    public static func latest(repository: String, session: URLSession = .shared) async throws -> ReleaseInfo? {
        guard let url = URL(string: "https://api.github.com/repos/\(repository)/releases/latest") else { throw UpdateError("invalid repository") }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("Finksafe-Updater", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return nil }
        guard status == 200 else { throw UpdateError("GitHub antwortet mit HTTP \(status)") }
        return parse(data)
    }
}

/// Downloads, verifies and installs a release.
public enum UpdateInstaller {
    public static let bundleIdentifier = "de.finksmart.finksafe"

    /// Downloads the archive (checking the published SHA-256 if present) and unpacks it.
    /// Returns the unpacked Finksafe.app, already verified with `verify`.
    public static func download(_ release: ReleaseInfo, into directory: URL, session: URLSession = .shared,
                                runningTeam: String? = runningTeamIdentifier()) async throws -> URL {
        let manager = FileManager.default
        try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        let (temporary, response) = try await session.download(from: release.archiveURL)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw UpdateError("Download fehlgeschlagen") }
        let archive = directory.appendingPathComponent(release.archiveName)
        try? manager.removeItem(at: archive)
        try manager.moveItem(at: temporary, to: archive)

        if let checksumURL = release.checksumURL {
            let (data, checksumResponse) = try await session.data(from: checksumURL)
            guard (checksumResponse as? HTTPURLResponse)?.statusCode == 200,
                  let expected = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isWhitespace).first.map(String.init)?.lowercased()
            else { throw UpdateError("Prüfsumme nicht lesbar") }
            guard try sha256(of: archive) == expected else { throw UpdateError("Prüfsumme stimmt nicht") }
        }

        let unpacked = directory.appendingPathComponent("Finksafe-\(release.version)", isDirectory: true)
        try? manager.removeItem(at: unpacked)
        try manager.createDirectory(at: unpacked, withIntermediateDirectories: true)
        try run("/usr/bin/ditto", ["-x", "-k", archive.path, unpacked.path])
        let app = unpacked.appendingPathComponent("Finksafe.app", isDirectory: true)
        guard manager.fileExists(atPath: app.path) else { throw UpdateError("Archiv enthält keine Finksafe.app") }
        try verify(candidate: app, expectedVersion: release.version, runningTeam: runningTeam)
        return app
    }

    /// The candidate must be a validly signed Finksafe from the same team as the running app,
    /// and carry the expected version. Same signer keeps the vault readable after the update.
    public static func verify(candidate: URL, expectedVersion: AppVersion?, runningTeam: String? = runningTeamIdentifier()) throws {
        guard let team = runningTeam else { throw UpdateError("Laufende App ist nicht mit einem Entwicklerzertifikat signiert – Update nur manuell") }
        guard team.allSatisfy({ $0.isLetter || $0.isNumber }) else { throw UpdateError("unerwartete Team-ID") }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(candidate as CFURL, [], &code) == errSecSuccess, let code else { throw UpdateError("Update nicht lesbar") }
        var requirement: SecRequirement?
        let text = "identifier \"\(bundleIdentifier)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else { throw UpdateError("Prüfregel ungültig") }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        guard SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else {
            throw UpdateError("Signatur des Updates passt nicht zur installierten App")
        }
        if let expectedVersion {
            let plist = candidate.appendingPathComponent("Contents/Info.plist")
            guard let info = NSDictionary(contentsOf: plist), let text = info["CFBundleShortVersionString"] as? String,
                  let version = AppVersion(text), version == expectedVersion else { throw UpdateError("Version im Update stimmt nicht") }
        }
    }

    /// Team identifier of the running app's signature (nil for ad-hoc or unsigned).
    public static func runningTeamIdentifier() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        return teamIdentifier(of: staticCode)
    }

    public static func teamIdentifier(of code: SecStaticCode) -> String? {
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dictionary = info as? [String: Any] else { return nil }
        return dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// Replaces the installed bundle with the verified candidate.
    public static func install(candidate: URL, replacing installed: URL) throws {
        _ = try FileManager.default.replaceItemAt(installed, withItemAt: candidate, backupItemName: nil, options: [])
    }

    static func sha256(of file: URL) throws -> String {
        SHA256.hash(data: try Data(contentsOf: file, options: .mappedIfSafe)).map { String(format: "%02x", $0) }.joined()
    }

    private static func run(_ tool: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw UpdateError("\(URL(fileURLWithPath: tool).lastPathComponent) fehlgeschlagen") }
    }
}
