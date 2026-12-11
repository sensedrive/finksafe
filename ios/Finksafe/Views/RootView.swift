import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Group {
            if model.pairing == nil {
                PairingView()
            } else {
                HomeView()
            }
        }
        .onOpenURL { model.handle(url: $0) }
        .alert(model.message?.title ?? "", isPresented: Binding(present: $model.message), presenting: model.message) { _ in
            Button("OK") {}
        } message: { message in
            Text(message.text)
        }
        .alert("Neu koppeln?", isPresented: Binding(present: $model.replaceLink), presenting: model.replaceLink) { _ in
            Button("Neu koppeln", role: .destructive) { Task { await model.replacePairing() } }
            Button("Abbrechen", role: .cancel) {}
        } message: { link in
            Text("Dieses iPhone ist mit „\(model.pairing?.mac ?? "")“ gekoppelt. Eine Kopplung mit „\(link.host)“ ersetzt sie.")
        }
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                Toast(text: toast)
                    .padding(.bottom, 24)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.35), value: model.toast)
        .sensoryFeedback(.success, trigger: model.toast) { _, new in new != nil }
    }
}
