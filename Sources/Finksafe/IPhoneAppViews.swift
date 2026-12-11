import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// „iPhone-App“ and „Apple-Push (APNs)“ sections inside the Fernfreigabe form: paired devices, pairing, APNs settings.
/// Pairing and saving APNs need Touch ID.
struct IPhoneAppSections: View {
    @EnvironmentObject private var model: AppModel
    let remote: RemoteStatus

    @State private var draft = APNsDraft(nil)
    @State private var baseline = APNsDraft(nil)
    /// Chosen .p8; only its URL is kept, the model reads it when saving.
    @State private var keyFile: URL?
    @State private var prepared = false
    @State private var savingAPNs = false
    @State private var confirmClear = false
    @State private var pairing = false
    @State private var pairingLink: OneTimeLink?
    @State private var renaming: PairedDevice?
    @State private var newName = ""
    @State private var deleting: PairedDevice?
    @State private var testing = false

    private struct APNsDraft: Equatable {
        var teamID: String
        var keyID: String
        var topic: String

        init(_ apns: APNsStatus?) {
            teamID = apns?.teamID ?? APNsStatus.defaultTeamID
            keyID = apns?.keyID ?? ""
            topic = apns?.topic ?? APNsStatus.defaultTopic
        }
    }

    var body: some View {
        devicesSection
            .onAppear {
                guard !prepared else { return }
                prepared = true
                load(remote.apns)
            }
            .onChange(of: remote.apns) { _, apns in
                if !apnsDirty { load(apns) }
            }
            .sheet(item: $pairingLink) { link in
                OneTimeLinkSheet(
                    title: "iPhone koppeln",
                    instructions: "Öffne die Finksafe-App auf dem iPhone und scanne den Code – oder scanne ihn mit der Kamera, das öffnet die App. Das iPhone legt dabei zwei Schlüssel in seinem Secure Enclave an; der Mac speichert nur die öffentlichen Teile. Tailscale muss auf dem iPhone aktiv sein.",
                    link: link,
                    items: { remote in remote?.devices.map { ($0.id, $0.name) } ?? [] },
                    success: { "iPhone „\($0)“ gekoppelt." },
                    renew: { [model] in await model.pairDevice() },
                    onClose: { pairingLink = nil }
                )
                .environmentObject(model)
            }
            .confirmationDialog("„\(deleting?.name ?? "")“ entkoppeln?",
                                isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                                presenting: deleting) { device in
                Button("Entkoppeln", role: .destructive) {
                    Task { await model.deleteDevice(device) }
                }
            } message: { _ in
                Text("Das iPhone kann danach nichts mehr freigeben und bekommt keine Push-Nachrichten mehr. Zum erneuten Verwenden neu koppeln.")
            }
            .alert("iPhone umbenennen",
                   isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } }),
                   presenting: renaming) { device in
                TextField("Name", text: $newName)
                Button("Umbenennen") {
                    let name = String(newName.trimmingCharacters(in: .whitespaces).prefix(40))
                    guard !name.isEmpty, name != device.name else { return }
                    Task { await model.renameDevice(device, to: name) }
                }
                Button("Abbrechen", role: .cancel) {}
            }
        apnsSection
            .confirmationDialog("Apple-Push ausschalten?", isPresented: $confirmClear) {
                Button("Ausschalten", role: .destructive) { Task { await model.clearAPNs() } }
            } message: {
                Text("Team-ID, Schlüssel-ID und Schlüssel werden aus dem Tresor gelöscht. Die gekoppelten iPhones bleiben; sie bekommen aber keine Push-Nachrichten mehr und sehen Anfragen erst beim Öffnen der App.")
            }
    }

    // MARK: Devices

    private var devicesSection: some View {
        Section {
            Text("Die Finksafe-App bekommt Anfragen per Push direkt von Apple – ohne ntfy – und du gibst sie mit Face ID in der App frei, auch direkt aus der Mitteilung. Ablehnen und Sperren gehen ohne Face ID. Die App erreicht den Mac über dein Tailnet.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(remote.devices) { device in
                deviceRow(device)
            }
            HStack {
                Button("iPhone koppeln …") { Task { await pair() } }
                    .disabled(pairing || !model.brokerRunning)
                if pairing { ProgressView().controlSize(.small) }
                Spacer()
                if remote.apns != nil, !remote.devices.isEmpty {
                    if testing { ProgressView().controlSize(.small) }
                    Button("Testnachricht senden") { Task { await testPush() } }
                        .disabled(testing || !model.brokerRunning)
                }
            }
            if remote.apns == nil {
                Text("Ohne Apple-Push-Einstellungen (unten) kommen keine Push-Nachrichten an; die App zeigt Anfragen dann erst beim Öffnen.")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } header: {
            Text("iPhone-App")
        }
    }

    private func deviceRow(_ device: PairedDevice) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "iphone")
                .font(.title3)
                .foregroundStyle(.tint)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(device.name).fontWeight(.medium)
                    pushBadge(device)
                    Badge(text: device.environmentLabel, color: .secondary)
                        .help(device.environment == "sandbox"
                              ? "Entwicklungs-Build der App – Push über Apples Sandbox."
                              : "TestFlight- oder App-Store-Build der App.")
                }
                Text(device.lastSeen.map { "Zuletzt gesehen \(formatRelative($0))" } ?? "Noch nicht gemeldet")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("Gekoppelt \(formatDate(device.created))")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            Spacer()
            Button("Umbenennen") {
                newName = device.name
                renaming = device
            }
            .controlSize(.small)
            Button("Entkoppeln", role: .destructive) { deleting = device }
                .controlSize(.small)
        }
        .disabled(!model.brokerRunning)
        .padding(.vertical, 3)
    }

    @ViewBuilder
    private func pushBadge(_ device: PairedDevice) -> some View {
        if !device.push {
            Badge(text: "Push aus", color: .secondary)
                .help("Das iPhone hat keinen Push-Token gemeldet – Mitteilungen in der App erlauben. Anfragen sieht es beim Öffnen der App.")
        } else if remote.apns == nil {
            Badge(text: "Push an · APNs fehlt", color: .orange)
                .help("Das iPhone ist bereit, aber ohne Apple-Push-Einstellungen sendet der Mac nichts.")
        } else {
            Badge(text: "Push an", color: .green)
        }
    }

    private func pair() async {
        pairing = true
        defer { pairing = false }
        let known = Set(model.status.remote?.devices.map(\.id) ?? [])
        guard let link = await model.pairDevice() else { return }
        pairingLink = OneTimeLink(link, known: known)
    }

    private func testPush() async {
        testing = true
        defer { testing = false }
        await model.testPush()
    }

    // MARK: APNs

    private var apnsSection: some View {
        Section {
            TextField("Team-ID", text: $draft.teamID, prompt: Text(APNsStatus.defaultTeamID))
            TextField("Schlüssel-ID", text: $draft.keyID, prompt: Text("10 Zeichen, z. B. aus AuthKey_…p8"))
            LabeledContent("Schlüssel (.p8)") {
                HStack(spacing: 8) {
                    if let keyFile {
                        Label("gesetzt", systemImage: "checkmark.circle")
                            .foregroundStyle(.orange)
                            .help(keyFile.lastPathComponent)
                        Text("wird beim Sichern übernommen").font(.caption).foregroundStyle(.secondary)
                        Button("Rückgängig") { self.keyFile = nil }.controlSize(.small)
                    } else if remote.apns?.keySet == true {
                        Label("gesetzt", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                    } else {
                        Text("nicht gesetzt").foregroundStyle(.secondary)
                    }
                    Button("Schlüssel (.p8) wählen …") { chooseKey() }
                        .controlSize(.small)
                }
            }
            TextField("Topic (Bundle-ID)", text: $draft.topic, prompt: Text(APNsStatus.defaultTopic))
            HStack {
                if remote.apns != nil {
                    Button("Apple-Push ausschalten …", role: .destructive) { confirmClear = true }
                        .disabled(savingAPNs || !model.brokerRunning)
                }
                Spacer()
                if savingAPNs { ProgressView().controlSize(.small) }
                Button("Apple-Push sichern") { Task { await saveAPNs() } }
                    .disabled(savingAPNs || !apnsDirty || !apnsComplete || !model.brokerRunning)
            }
        } header: {
            Text("Apple-Push (APNs)")
        } footer: {
            Text("Unter developer.apple.com → Certificates, IDs & Profiles → Keys einen Schlüssel mit „Apple Push Notifications service (APNs)“ anlegen und die .p8-Datei laden. Der Schlüssel liegt danach nur im Tresor und wird nie wieder angezeigt. Ein Schlüssel gilt für Sandbox und Produktion.")
        }
    }

    private var apnsDirty: Bool { draft != baseline || keyFile != nil }

    private var apnsComplete: Bool {
        !trimmed(draft.teamID).isEmpty && !trimmed(draft.keyID).isEmpty && !trimmed(draft.topic).isEmpty
            && (keyFile != nil || remote.apns?.keySet == true)
    }

    private func trimmed(_ text: String) -> String { text.trimmingCharacters(in: .whitespaces) }

    private func load(_ apns: APNsStatus?) {
        let next = APNsDraft(apns)
        draft = next
        baseline = next
        keyFile = nil
    }

    private func chooseKey() {
        let panel = NSOpenPanel()
        panel.title = "APNs-Schlüssel wählen"
        panel.message = "Die .p8-Datei von developer.apple.com (AuthKey_<Schlüssel-ID>.p8)"
        panel.prompt = "Wählen"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if let type = UTType(filenameExtension: "p8") { panel.allowedContentTypes = [type] }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        keyFile = url
        // Apple names the file after the key: AuthKey_ABCDE12345.p8
        let name = url.deletingPathExtension().lastPathComponent
        if name.hasPrefix("AuthKey_") {
            let id = String(name.dropFirst("AuthKey_".count))
            if id.count == 10 { draft.keyID = id }
        }
    }

    private func saveAPNs() async {
        savingAPNs = true
        defer { savingAPNs = false }
        let saved = await model.saveAPNs(teamID: trimmed(draft.teamID).uppercased(), keyID: trimmed(draft.keyID).uppercased(),
                                         topic: trimmed(draft.topic), keyFile: keyFile)
        if saved { load(model.status.remote?.apns) }
    }
}

/// Small coloured capsule, e.g. „Push an“.
private struct Badge: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .foregroundStyle(color)
            .background(Capsule().fill(color.opacity(0.15)))
    }
}
