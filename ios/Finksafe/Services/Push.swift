import Foundation
import UserNotifications

/// APNs registration details and the actionable categories.
enum Push {
    /// Access requests: approve (opens the app, Face ID) or deny from the notification.
    static let category = "ACCESS_REQUEST"
    /// Command requests: only „Ablehnen“; approving needs the command read in the app.
    static let commandCategory = "COMMAND_REQUEST"
    static let approveAction = "APPROVE"
    static let denyAction = "DENY"

    /// Which APNs gateway the broker must use for this build's token.
    static var environment: String {
        #if DEBUG
        return "sandbox"
        #else
        return "production"
        #endif
    }

    static func registerCategories() {
        let approve = UNNotificationAction(identifier: approveAction, title: "Freigeben",
                                           options: [.foreground, .authenticationRequired],
                                           icon: UNNotificationActionIcon(systemImageName: "faceid"))
        let deny = UNNotificationAction(identifier: denyAction, title: "Ablehnen",
                                        options: [.destructive, .authenticationRequired],
                                        icon: UNNotificationActionIcon(systemImageName: "xmark"))
        let request = UNNotificationCategory(identifier: category, actions: [approve, deny], intentIdentifiers: [])
        let command = UNNotificationCategory(identifier: commandCategory, actions: [deny], intentIdentifiers: [])
        UNUserNotificationCenter.current().setNotificationCategories([request, command])
    }

    static func hex(_ token: Data) -> String {
        token.map { String(format: "%02x", $0) }.joined()
    }

    /// Tells the user that an action taken from a notification (in the background) did not work.
    static func notifyFailure(title: String, text: String) async {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = text
        content.sound = .default
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(request)
    }
}
