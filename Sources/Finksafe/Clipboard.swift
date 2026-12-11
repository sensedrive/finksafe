import AppKit

/// Copies to this Mac's clipboard. Secrets are marked concealed/transient (clipboard managers skip them), stay off
/// Universal Clipboard and are cleared after `secretLifetime` unless something else was copied in between.
@MainActor
enum Clipboard {
    static let secretLifetime: TimeInterval = 60
    private static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    private static let transient = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    static func copy(_ text: String) {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(text, forType: .string)
    }

    static func copySecret(_ text: String) {
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(text, forType: .string)
        board.setString("", forType: concealed)
        board.setString("", forType: transient)
        let change = board.changeCount
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(secretLifetime))
            if board.changeCount == change { board.clearContents() }
        }
    }
}
