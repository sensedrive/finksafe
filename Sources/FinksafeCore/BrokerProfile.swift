import Foundation

/// Fixed ports, keychain coordinates and plugin locations. Nothing here comes from MCP.
public struct BrokerProfile: Sendable {
    public static let productionBrokerPort: UInt16 = 47123
    public static let endToEndBrokerPort: UInt16 = 47133
    /// Approval pages of the Fernfreigabe (plain HTTP on 127.0.0.1, exposed in the tailnet by `tailscale serve` on
    /// RemoteSettings.defaultPort). Must differ from the tailnet port: tailscale serve listens on *:<that port>.
    public static let productionApprovalPort: UInt16 = 47125
    public static let endToEndApprovalPort: UInt16 = 47134

    public let name: String
    public let brokerPort: UInt16
    public let approvalPort: UInt16
    public let vaultService: String
    public let vaultAccount: String
    public let pluginDirectories: [URL]
    /// Production brokers accept control only from the signed Finksafe app that launched them
    /// and load plugins only from their own signed bundle.
    public let verifiesParent: Bool
    public let allowsVaultDeletion: Bool

    /// Finksafe.app/Contents/Resources/plugins (macOS) or <prefix>/share/finksafe/plugins for <prefix>/bin/finksafe-broker
    /// (Linux), derived from the broker's own location.
    public static var bundledPlugins: URL? {
        #if os(Linux)
        Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("share/finksafe/plugins", isDirectory: true)
        #else
        Bundle.main.executableURL?.deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/plugins", isDirectory: true)
        #endif
    }

    public static var production: BrokerProfile {
        BrokerProfile(
            name: "production", brokerPort: productionBrokerPort, approvalPort: productionApprovalPort,
            vaultService: "de.finksmart.finksafe.vault", vaultAccount: "default",
            pluginDirectories: [bundledPlugins].compactMap { $0 },
            // Linux: no app bundle; the broker runs as its own system user and root owns the plugin directory.
            verifiesParent: isMacOS, allowsVaultDeletion: false
        )
    }

    /// Automated tests: own port and vault item per run; extra plugin directory allowed.
    public static func endToEnd(runID: String, extraPlugins: URL?) -> BrokerProfile? {
        guard (1...32).contains(runID.count), runID.allSatisfy({ $0.isASCII && ($0.isLowercase || $0.isNumber) }) else { return nil }
        return BrokerProfile(
            name: "e2e", brokerPort: endToEndBrokerPort, approvalPort: endToEndApprovalPort,
            vaultService: "de.finksmart.finksafe.e2e.vault", vaultAccount: "e2e-\(runID)",
            pluginDirectories: [bundledPlugins, extraPlugins].compactMap { $0 },
            verifiesParent: false, allowsVaultDeletion: true
        )
    }

    #if os(macOS)
    static let isMacOS = true
    #else
    static let isMacOS = false
    #endif
}
