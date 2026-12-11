import AppKit
import SwiftUI

@main
struct FinksafeApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel()
    @StateObject private var updates = UpdateModel()

    init() {
        #if DEBUG
        if let dir = ProcessInfo.processInfo.environment["FINKSAFE_RENDER_SHOTS"] {
            ShotRenderer.run(into: URL(fileURLWithPath: dir))
            exit(0)
        }
        #endif
    }

    var body: some Scene {
        Window("Finksafe", id: "main") {
            RootView()
                .environmentObject(model)
                .environmentObject(updates)
                .frame(minWidth: 820, minHeight: 500)
        }
        .defaultSize(width: 1000, height: 640)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Nach Updates suchen …") { Task { await updates.check(manual: true) } }
                    .disabled(updates.isBusy)
                Button("Not-Aus …") { model.confirmEmergency = true }
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
