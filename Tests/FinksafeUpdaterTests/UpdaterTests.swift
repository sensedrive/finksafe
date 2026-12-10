import FinksafeUpdater
import Foundation
import XCTest

final class UpdaterTests: XCTestCase {
    func testVersionOrdering() {
        XCTAssertLessThan(AppVersion("0.2.0")!, AppVersion("v0.10.0")!)
        XCTAssertLessThan(AppVersion("1.2")!, AppVersion("1.2.1")!)
        XCTAssertEqual(AppVersion("1.2")!, AppVersion("1.2.0")!)
        XCTAssertNil(AppVersion("1.2.0-beta"))
        XCTAssertNil(AppVersion(""))
    }

    private func release(_ overrides: [String: Any] = [:]) -> Data {
        var object: [String: Any] = [
            "tag_name": "v0.3.0", "name": "Finksafe 0.3.0", "body": "- Neu: Updates", "draft": false, "prerelease": false,
            "html_url": "https://github.com/sensedrive/finksafe/releases/tag/v0.3.0",
            "published_at": "2026-12-10T12:00:00Z",
            "assets": [
                ["name": "Finksafe-0.3.0.zip", "browser_download_url": "https://github.com/sensedrive/finksafe/releases/download/v0.3.0/Finksafe-0.3.0.zip"],
                ["name": "Finksafe-0.3.0.zip.sha256", "browser_download_url": "https://github.com/sensedrive/finksafe/releases/download/v0.3.0/Finksafe-0.3.0.zip.sha256"],
            ],
        ]
        overrides.forEach { object[$0.key] = $0.value }
        return try! JSONSerialization.data(withJSONObject: object)
    }

    func testParsesLatestRelease() throws {
        let info = try XCTUnwrap(ReleaseFeed.parse(release()))
        XCTAssertEqual(info.version, AppVersion("0.3.0"))
        XCTAssertEqual(info.archiveName, "Finksafe-0.3.0.zip")
        XCTAssertEqual(info.checksumURL?.lastPathComponent, "Finksafe-0.3.0.zip.sha256")
        XCTAssertEqual(info.notes, "- Neu: Updates")
        XCTAssertNotNil(info.published)
    }

    func testIgnoresDraftsPrereleasesAndReleasesWithoutApp() {
        XCTAssertNil(ReleaseFeed.parse(release(["draft": true])))
        XCTAssertNil(ReleaseFeed.parse(release(["prerelease": true])))
        XCTAssertNil(ReleaseFeed.parse(release(["assets": [] as [Any]])))
        XCTAssertNil(ReleaseFeed.parse(release(["tag_name": "nightly"])))
        XCTAssertNil(ReleaseFeed.parse(release(["assets": [["name": "Finksafe-0.3.0.zip", "browser_download_url": "http://insecure.example/x.zip"]]])))
    }

    /// Uses the bundle from `make build` when present: it must pass against its own team
    /// and fail against any other team.
    func testSignatureCheckAgainstBuiltApp() throws {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("build/Finksafe.app")
        guard FileManager.default.fileExists(atPath: app.path) else { throw XCTSkip("build/Finksafe.app missing – run make build") }
        var code: SecStaticCode?
        XCTAssertEqual(SecStaticCodeCreateWithPath(app as CFURL, [], &code), errSecSuccess)
        guard let team = code.flatMap(UpdateInstaller.teamIdentifier(of:)) else { throw XCTSkip("build is ad-hoc signed") }
        let version = (NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist"))?["CFBundleShortVersionString"] as? String).flatMap(AppVersion.init)

        XCTAssertNoThrow(try UpdateInstaller.verify(candidate: app, expectedVersion: version, runningTeam: team))
        XCTAssertThrowsError(try UpdateInstaller.verify(candidate: app, expectedVersion: version, runningTeam: "ABCDE12345"))
        XCTAssertThrowsError(try UpdateInstaller.verify(candidate: app, expectedVersion: AppVersion("99.0.0"), runningTeam: team))
        XCTAssertThrowsError(try UpdateInstaller.verify(candidate: app, expectedVersion: version, runningTeam: nil))
    }
}
