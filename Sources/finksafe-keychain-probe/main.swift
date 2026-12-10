// finksafe-keychain-probe: a foreign process trying to read the Finksafe item silently.
// Prints only the outcome, never the secret. Exit 0 = refused, 2 = read succeeded, 3 = not found.
import FinksafeCore
import Foundation

func option(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let index = args.firstIndex(of: name), index + 1 < args.count else { return nil }
    return args[index + 1]
}

guard let service = option("--service"), let account = option("--account") else {
    FileHandle.standardError.write(Data("usage: finksafe-keychain-probe --service S --account A\n".utf8))
    exit(64)
}

switch KeychainStore(service: service, account: account).read(allowUserInteraction: false) {
case .found:
    print("read_ok")
    exit(2)
case .notFound:
    print("not_found")
    exit(3)
case .denied(let status):
    print("denied \(status)")
    exit(0)
}
