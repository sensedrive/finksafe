import SwiftUI

struct RootView: View {
    enum Tab { case approvals, vault }

    @Environment(AppModel.self) private var model
    @Environment(SyncModel.self) private var sync
    @Environment(\.scenePhase) private var scenePhase
    @State private var tab: Tab = AppModel.shared.pairing == nil && SyncModel.shared.startsInVault ? .vault : .approvals

    var body: some View {
        @Bindable var model = model
        TabView(selection: $tab) {
            Group {
                if model.pairing == nil {
                    PairingView()
                } else {
                    HomeView()
                }
            }
            .tabItem { Label("Freigaben", systemImage: "checkmark.shield") }
            .tag(Tab.approvals)

            VaultView()
                .tabItem { Label("Tresor", systemImage: "key") }
                .tag(Tab.vault)
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { sync.lock() }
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
                    .padding(.bottom, 64)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.35), value: model.toast)
        .sensoryFeedback(.success, trigger: model.toast) { _, new in new != nil }
    }
}
