import AppKit
import FinksafeUpdater
import Foundation

/// Looks for new GitHub releases, downloads and verifies them, installs and relaunches.
@MainActor
final class UpdateModel: ObservableObject {
    enum State: Equatable {
        case idle
        case checking
        case upToDate(checkedAt: Date)
        case available(ReleaseInfo)
        case downloading
        case ready(ReleaseInfo, URL)
        case installing
        case failed(String)
    }

    @Published private(set) var state = State.idle
    /// Newest release above the running version; kept while downloading/installing or after a failure.
    @Published private(set) var release: ReleaseInfo?
    /// Verified Finksafe.app in the cache; kept when installing fails so it can be shown in the Finder.
    @Published private(set) var downloadedApp: URL?
    @Published var showSheet = false
    @Published var alert: String?
    @Published var autoCheck: Bool {
        didSet { UserDefaults.standard.set(autoCheck, forKey: Self.autoCheckKey) }
    }

    let currentVersionText: String
    /// False for ad-hoc builds: a downloaded update could not be verified against the running signature.
    let canInstall: Bool

    private static let autoCheckKey = "autoCheckUpdates"
    private let repository: String?
    private let currentVersion: AppVersion?
    private var scheduler: Task<Void, Never>?

    init() {
        let info = Bundle.main.infoDictionary ?? [:]
        currentVersionText = info["CFBundleShortVersionString"] as? String ?? "0"
        currentVersion = AppVersion(currentVersionText)
        repository = (Bundle.main.object(forInfoDictionaryKey: "FinksafeUpdateRepository") as? String)
            .flatMap { $0.isEmpty ? nil : $0 }
        canInstall = UpdateInstaller.runningTeamIdentifier() != nil
        autoCheck = UserDefaults.standard.object(forKey: Self.autoCheckKey) as? Bool ?? true
        scheduler = Task { [weak self] in
            try? await Task.sleep(for: .seconds(10))
            while !Task.isCancelled {
                if let self, self.autoCheck { await self.check(manual: false) }
                try? await Task.sleep(for: .seconds(6 * 3600))
            }
        }
    }

    var isBusy: Bool {
        switch state {
        case .checking, .downloading, .installing: return true
        default: return false
        }
    }

    func check(manual: Bool) async {
        if isBusy { return }
        if !manual, downloadedApp != nil { return }
        guard let repository else {
            if manual { alert = "Für diese Installation ist keine Update-Quelle hinterlegt." }
            return
        }
        state = .checking
        do {
            let latest = try await ReleaseFeed.latest(repository: repository)
            if let latest, let currentVersion, latest.version > currentVersion {
                if latest != release { downloadedApp = nil }
                release = latest
                if let downloadedApp { state = .ready(latest, downloadedApp) } else { state = .available(latest) }
                if manual { showSheet = true }
            } else {
                release = nil
                downloadedApp = nil
                state = .upToDate(checkedAt: Date())
                if manual { alert = "Finksafe \(currentVersionText) ist aktuell." }
            }
        } catch {
            let message = Self.message(error)
            state = .failed(message)
            if manual { alert = message }
        }
    }

    func download() async {
        guard let release, canInstall, !isBusy else { return }
        state = .downloading
        let directory = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/Finksafe/Updates", isDirectory: true)
        do {
            let app = try await UpdateInstaller.download(release, into: directory)
            downloadedApp = app
            state = .ready(release, app)
        } catch {
            state = .failed(Self.message(error))
        }
    }

    /// Replaces the running bundle, starts a helper that reopens it once this process is gone, and quits.
    func installAndRelaunch() {
        guard let downloadedApp, canInstall else { return }
        state = .installing
        let bundle = Bundle.main.bundleURL
        do {
            try UpdateInstaller.install(candidate: downloadedApp, replacing: bundle)
        } catch {
            state = .failed(Self.message(error))
            return
        }
        self.downloadedApp = nil
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sh")
        helper.arguments = [
            "-c", "while /bin/kill -0 \"$1\" 2>/dev/null; do /bin/sleep 0.2; done; /usr/bin/open \"$2\"",
            "finksafe-relaunch", String(ProcessInfo.processInfo.processIdentifier), bundle.path,
        ]
        do {
            try helper.run()
        } catch {
            state = .failed("Update installiert, Neustart fehlgeschlagen – bitte Finksafe selbst neu öffnen.")
            return
        }
        // AppKit ignores terminate while the sheet's modal session runs: close it first, quit on a later
        // run-loop turn. Quitting closes the broker's stdin, which ends the broker.
        showSheet = false
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(500))
            NSApp.terminate(nil)
        }
    }

    func showInFinder() {
        guard let downloadedApp else { return }
        NSWorkspace.shared.activateFileViewerSelecting([downloadedApp])
    }

    private static func message(_ error: Error) -> String {
        if let update = error as? UpdateError { return update.message }
        if let url = error as? URLError { return "Keine Verbindung zu GitHub (\(url.code.rawValue))." }
        return error.localizedDescription
    }
}
