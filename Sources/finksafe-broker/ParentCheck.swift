#if os(macOS)
import Foundation
import Security

/// Production brokers serve only the Finksafe app bundle they live in: the parent
/// process must carry a valid signature with identifier de.finksmart.finksafe and
/// run from the same bundle. Hardened runtime keeps other processes from injecting
/// into the app. This is defense in depth, not the isolation boundary (see README).
enum ParentCheck {
    static let appIdentifier = "de.finksmart.finksafe"

    static func parentIsFinksafeApp() -> Bool {
        var code: SecCode?
        let attributes = [kSecGuestAttributePid: NSNumber(value: getppid())] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else { return false }

        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("identifier \"\(appIdentifier)\"" as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return false }

        var staticCode: SecStaticCode?
        var parentPath: CFURL?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopyPath(staticCode, [], &parentPath) == errSecSuccess,
              let parentURL = parentPath as URL?,
              let ownExecutable = Bundle.main.executableURL else { return false }

        // .../Finksafe.app/Contents/MacOS/finksafe-broker -> .../Finksafe.app
        let ownBundle = canonical(ownExecutable.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent())
        let parent = canonical(parentURL)
        return parent == ownBundle || parent == canonical(ownBundle.appendingPathComponent("Contents/MacOS/Finksafe"))
    }

    /// The bundle that contains this broker (and its plugins) still matches its signature.
    /// Modified plugin files invalidate the app's sealed resources.
    static func ownBundleIsIntact() -> Bool {
        guard let ownExecutable = Bundle.main.executableURL else { return false }
        let bundle = ownExecutable.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(bundle as CFURL, [], &code) == errSecSuccess, let code else { return false }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("identifier \"\(appIdentifier)\"" as CFString, [], &requirement) == errSecSuccess else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckNestedCode | kSecCSStrictValidate), requirement) == errSecSuccess
    }

    private static func canonical(_ url: URL) -> URL {
        url.resolvingSymlinksInPath().standardizedFileURL
    }
}
#endif
