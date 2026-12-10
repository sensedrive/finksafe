// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Finksafe",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "FinksafeCore"),
        // Update check, download and signature verification for the app (no secrets involved).
        .target(name: "FinksafeUpdater"),
        // The app talks to the broker only through the JSON control channel; no shared vault code.
        .executableTarget(name: "Finksafe", dependencies: ["FinksafeUpdater"]),
        .executableTarget(name: "finksafe-broker", dependencies: ["FinksafeCore"]),
        // Terminal setup of the Fernfreigabe (password-gated, talks to the broker's request channel).
        .executableTarget(name: "finksafe-cli"),
        .executableTarget(name: "finksafe-plugin-test", dependencies: ["FinksafeCore"]),
        .executableTarget(name: "finksafe-keychain-probe", dependencies: ["FinksafeCore"]),
        .testTarget(name: "FinksafeCoreTests", dependencies: ["FinksafeCore"]),
        .testTarget(name: "FinksafeUpdaterTests", dependencies: ["FinksafeUpdater"]),
    ],
    swiftLanguageModes: [.v5]
)
