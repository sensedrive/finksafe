// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Finksafe",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        // Sync folder formats and crypto; used by the iPhone app (local package).
        .library(name: "FinksafeSync", targets: ["FinksafeSync"]),
    ],
    dependencies: [
        // CryptoKit API on Linux; on Apple platforms `Crypto` forwards to CryptoKit.
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
    ],
    targets: [
        // Pure Foundation + Crypto: builds on macOS, Linux and iOS.
        .target(name: "FinksafeSync", dependencies: [.product(name: "Crypto", package: "swift-crypto")]),
        .target(name: "FinksafeCore", dependencies: ["FinksafeSync", .product(name: "Crypto", package: "swift-crypto")]),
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
        .testTarget(name: "FinksafeSyncTests", dependencies: ["FinksafeSync"]),
        .testTarget(name: "FinksafeUpdaterTests", dependencies: ["FinksafeUpdater"]),
    ],
    swiftLanguageModes: [.v5]
)
