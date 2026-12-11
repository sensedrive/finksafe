import SwiftUI
import UserNotifications

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(SyncModel.self) private var sync
    @Environment(\.scenePhase) private var scenePhase
    @State private var confirmUnpair = false

    var body: some View {
        @Bindable var model = model
        Form {
            if let pairing = model.pairing {
                Section {
                    LabeledContent("Name", value: pairing.name)
                    LabeledContent("Geräte-ID") {
                        Text(pairing.deviceID).font(.footnote.monospaced())
                    }
                } header: {
                    Text("Dieses iPhone")
                } footer: {
                    Text("Den Namen änderst du am Mac unter „Fernfreigabe“.")
                }

                Section("Mac") {
                    stacked("Name", pairing.mac)
                    stacked("Adresse", pairing.origin.absoluteString)
                }
            }

            Section {
                NavigationLink {
                    SyncSettingsView()
                } label: {
                    LabeledContent("Tresor synchronisieren", value: syncText)
                }
            } footer: {
                Text("Liest den Tresor deiner Rechner aus einem gemeinsamen Ordner. Werte kopierst du mit Face ID.")
            }

            Section {
                LabeledContent("Mitteilungen", value: notificationText)
                LabeledContent("Push am Mac", value: model.pushActive ? "eingerichtet" : "fehlt")
                switch model.notificationStatus {
                case .notDetermined:
                    Button("Mitteilungen erlauben") { Task { await model.requestNotifications() } }
                case .denied:
                    Button("In den Einstellungen erlauben") {
                        if let url = URL(string: UIApplication.openNotificationSettingsURLString) { UIApplication.shared.open(url) }
                    }
                default:
                    EmptyView()
                }
            } header: {
                Text("Mitteilungen")
            } footer: {
                Text("Fragt ein Agent nach Zugriff, meldet sich der Mac per Push. Freigeben und Ablehnen geht direkt aus der Mitteilung.")
            }

            Section {
                Button(role: .destructive) {
                    confirmUnpair = true
                } label: {
                    HStack {
                        Text("Entkoppeln")
                        if model.isBusy("unpair") {
                            Spacer()
                            ProgressView()
                        }
                    }
                }
                .disabled(model.isBusy("unpair"))
            } footer: {
                Text("Der Mac vergisst dieses iPhone und die Schlüssel auf dem iPhone werden gelöscht. Zum erneuten Koppeln brauchst du einen neuen QR-Code vom Mac.")
            }

            Section {
                LabeledContent("Version", value: Self.version)
            }
        }
        .navigationTitle("Einstellungen")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("iPhone entkoppeln?", isPresented: $confirmUnpair, titleVisibility: .visible) {
            Button("Entkoppeln", role: .destructive) { Task { await model.unpair() } }
        } message: {
            Text("Danach kannst du mit diesem iPhone nichts mehr freigeben.")
        }
        .alert("Nur auf diesem iPhone entfernen?", isPresented: $model.offerLocalUnpair) {
            Button("Entfernen", role: .destructive) { model.forget() }
            Button("Abbrechen", role: .cancel) {}
        } message: {
            Text("Der Mac ist nicht erreichbar. Lösche das Gerät später auch am Mac unter „Fernfreigabe“.")
        }
        .task(id: scenePhase) { await model.refreshNotificationStatus() }
    }

    /// Label above a long value (host names do not fit beside a label).
    private func stacked(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
            Text(value)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }

    private var syncText: String {
        switch sync.phase {
        case .setup: "aus"
        case .waiting: "wartet"
        case .joined: "an"
        }
    }

    private var notificationText: String {
        switch model.notificationStatus {
        case .authorized: "erlaubt"
        case .denied: "aus"
        case .provisional: "vorläufig"
        case .ephemeral: "vorübergehend"
        case .notDetermined: "nicht gefragt"
        @unknown default: "unbekannt"
        }
    }

    private static var version: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        return "\(short) (\(build))"
    }
}
