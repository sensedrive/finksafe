// Linux (ADR 0005): the broker runs headless as system user `finksafe` under systemd. Paths come from the unit
// (StateDirectory=, RuntimeDirectory=, LoadCredentialEncrypted=) or, for tests, from options.
#if os(Linux)
import FinksafeCore
import Foundation
import Glibc

private let environment = ProcessInfo.processInfo.environment

/// Vault and audit log: --state-dir, $STATE_DIRECTORY or /var/lib/finksafe.
let stateDirectory = URL(
    fileURLWithPath: option("--state-dir") ?? environment["STATE_DIRECTORY"]?.split(separator: ":").first.map(String.init)
        ?? "/var/lib/finksafe",
    isDirectory: true
)

/// finksafe-cli's socket: --admin-socket, $RUNTIME_DIRECTORY/admin.sock or /run/finksafe/admin.sock.
let adminSocketPath = option("--admin-socket")
    ?? environment["RUNTIME_DIRECTORY"]?.split(separator: ":").first.map { "\($0)/admin.sock" }
    ?? "/run/finksafe/admin.sock"

/// Members of this group (and root) may manage the broker.
let adminGroup = option("--admin-group") ?? "finksafe-admin"

/// Private files by default; libcurl must not pick up a proxy from the environment (no proxies, like on macOS).
func prepareLinuxProcess() {
    umask(0o077)
    for name in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] { unsetenv(name) }
}

/// The vault file with its key from systemd's credentials (or --vault-key-file). Without a key the broker does not start.
func linuxVaultStore() -> EncryptedFileStore {
    guard let keyPath = option("--vault-key-file") ?? environment["CREDENTIALS_DIRECTORY"].map({ "\($0)/vault-key" }) else {
        fail("refusing to start: no vault key – systemd LoadCredentialEncrypted=vault-key:/etc/finksafe/vault-key.cred (or --vault-key-file)", code: 78)
    }
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: stateDirectory.path, isDirectory: &isDirectory), isDirectory.boolValue else {
        fail("refusing to start: state directory \(stateDirectory.path) missing", code: 78)
    }
    do {
        return try EncryptedFileStore(file: stateDirectory.appendingPathComponent("vault.fsv"), keyFile: URL(fileURLWithPath: keyPath))
    } catch let problem as EncryptedFileStore.Failure where problem.code == "key_invalid" {
        fail("refusing to start: vault key \(keyPath) must be exactly \(EncryptedFileStore.keySize) bytes", code: 78)
    } catch {
        fail("refusing to start: vault key \(keyPath) missing or unreadable", code: 78)
    }
}
#endif
