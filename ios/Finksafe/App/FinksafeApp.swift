import SwiftUI
import UIKit
import UserNotifications

@main
struct FinksafeApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(AppModel.shared)
                .environment(SyncModel.shared)
                .environment(\.locale, Locale(identifier: "de_DE"))
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        // Before returning: a notification action may have launched the app.
        UNUserNotificationCenter.current().delegate = self
        Push.registerCategories()
        Task { await AppModel.shared.startPush() }
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        AppModel.shared.setPushToken(Push.hex(deviceToken))
    }

    // Completion-handler variants: UIKit requires the handler on the main thread, which the async variants do not
    // guarantee (crash when an action is handled in the background).
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
        Task { await AppModel.shared.refresh() }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let action = response.actionIdentifier
        let requestID = response.notification.request.content.userInfo["request_id"] as? String
        Task { @MainActor in
            await AppModel.shared.handleNotification(action: action, requestID: requestID)
            completionHandler()
        }
    }
}
