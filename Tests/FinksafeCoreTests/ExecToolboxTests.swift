import FinksafeCore
import XCTest

/// The shipped toolbox (`toolbox/*.json`) against the shipped plugins: every example plans cleanly for every plugin
/// the profile names.
final class ExecToolboxTests: XCTestCase {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    func testShippedProfilesFitTheirPlugins() throws {
        let toolbox = try Toolbox.load(directories: [root.appendingPathComponent("toolbox"), root.appendingPathComponent("missing-dir")])
        let plugins = try PluginLoader.load(directories: [root.appendingPathComponent("plugins")])
        XCTAssertGreaterThanOrEqual(toolbox.count, 25)
        for id in ["psql", "mysql", "redis-cli", "doctl", "hcloud", "gh", "glab", "docker-login", "helm-registry", "helm", "kubectl", "aws",
                   "ssh", "sshpass", "git", "curl", "npm", "wrangler", "flyctl", "vercel", "netlify", "stripe", "supabase", "sentry-cli",
                   "restic", "borg", "rclone", "terraform"] {
            XCTAssertNotNil(toolbox[id], id)
        }
        for profile in toolbox.values {
            XCTAssertFalse(profile.examples.isEmpty, profile.id)
            for pluginID in profile.plugins {
                guard let plugin = plugins[pluginID] else {
                    XCTFail("\(profile.id): unknown plugin \(pluginID)")
                    continue
                }
                var values: [String: String] = [:]
                for field in plugin.fields where field.type != .passkey {
                    values[field.key] = field.type == .totp ? "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" : "value-\(field.key)"
                }
                let entry = VaultEntry(id: "e", name: "E", plugin: pluginID, values: values, passkeys: [:], created: Date())
                for example in profile.examples {
                    do {
                        let plan = try CommandPlanner.plan(entry: entry, plugin: plugin, request: ExecRequest(argv: example), toolbox: toolbox)
                        XCTAssertEqual(plan.profile?.id, profile.id, "\(profile.id)/\(pluginID): \(example)")
                        let codes = plan.risks.map(\.code)
                        XCTAssertTrue(Set(codes).isSubset(of: ["persists"]), "\(profile.id)/\(pluginID): \(codes)")
                        XCTAssertEqual(codes.contains("persists"), profile.persists != nil, profile.id)
                    } catch {
                        XCTFail("\(profile.id)/\(pluginID) \(example): \(error)")
                    }
                }
            }
        }
    }

    func testProfileLookupPrefersFittingPlugin() throws {
        let toolbox = try Toolbox.load(directories: [root.appendingPathComponent("toolbox")])
        XCTAssertEqual(Toolbox.profile(for: "/opt/homebrew/bin/helm", explicit: nil, in: toolbox, plugin: "kubernetes")?.id, "helm")
        XCTAssertEqual(Toolbox.profile(for: "helm", explicit: nil, in: toolbox, plugin: "docker-registry")?.id, "helm-registry")
        XCTAssertEqual(Toolbox.profile(for: "terraform", explicit: nil, in: toolbox, plugin: "aws")?.id, "terraform-aws")
        XCTAssertEqual(Toolbox.profile(for: "tofu", explicit: nil, in: toolbox, plugin: "zugang")?.id, "terraform")
        XCTAssertNil(Toolbox.profile(for: "nothing", explicit: nil, in: toolbox))
    }

    func testInvalidProfilesAreRejected() {
        let bad = [
            #"{"id":"x","binaries":[]}"#,
            #"{"id":"X","binaries":["x"]}"#,
            #"{"id":"x","binaries":["x"],"env":{"A":"{{files.f}}"}}"#,
            #"{"id":"x","binaries":["x"],"files":{"f":"{{files.g}}","g":""}}"#,
            #"{"id":"x","binaries":["x"],"examples":[["y"]]}"#,
        ]
        for json in bad {
            XCTAssertThrowsError(try Toolbox.parse(Data(json.utf8), file: "x.json"), json)
        }
    }
}
