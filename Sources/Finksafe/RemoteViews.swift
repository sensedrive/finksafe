import AppKit
import CoreImage.CIFilterBuiltins
import SwiftUI

/// Content column: passkeys allowed to approve requests remotely, plus „Passkey hinzufügen …“.
struct RemoteCredentialListView: View {
    @EnvironmentObject private var model: AppModel
    @State private var renaming: RemoteCredential?
    @State private var newName = ""
    @State private var deleting: RemoteCredential?
    @State private var enrollment: OneTimeLink?
    @State private var working = false

    var body: some View {
        List {
            ForEach(model.status.remote?.credentials ?? []) { credential in
                HStack(spacing: 10) {
                    Image(systemName: "person.badge.key.fill")
                        .font(.title3)
                        .foregroundStyle(.tint)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(credential.name).fontWeight(.medium)
                        Text("Erstellt \(formatDate(credential.created))")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    Spacer()
                    Button("Umbenennen") {
                        newName = credential.name
                        renaming = credential
                    }
                    .controlSize(.small)
                    Button("Löschen", role: .destructive) { deleting = credential }
                        .controlSize(.small)
                }
                .disabled(!model.brokerRunning)
                .padding(.vertical, 3)
            }
        }
        .overlay {
            if let remote = model.status.remote {
                if remote.credentials.isEmpty && remote.devices.isEmpty {
                    ContentUnavailableView("Noch kein iPhone", systemImage: "iphone",
                                           description: Text("Rechts „iPhone koppeln …“ für die Finksafe-App – oder hier mit „Passkey hinzufügen …“ einen Passkey für die Freigabeseite anlegen. Erst dann lässt sich eine Anfrage unterwegs freigeben."))
                } else if remote.credentials.isEmpty {
                    ContentUnavailableView("Keine Passkeys", systemImage: "person.badge.key",
                                           description: Text("Passkeys braucht nur die Freigabeseite im Browser. Die gekoppelten iPhones stehen rechts unter „iPhone-App“."))
                }
            } else {
                ContentUnavailableView("Nicht eingerichtet", systemImage: "iphone.slash",
                                       description: Text("Rechts die Tailscale-Adresse eintragen und sichern."))
            }
        }
        .safeAreaInset(edge: .bottom) {
            Button {
                Task { await enroll() }
            } label: {
                Label("Passkey hinzufügen …", systemImage: "plus").frame(maxWidth: .infinity)
            }
            .controlSize(.large)
            .disabled(working || model.status.remote == nil || !model.brokerRunning)
            .padding(12)
            .background(.bar)
        }
        .confirmationDialog("Passkey „\(deleting?.name ?? "")“ löschen?",
                            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            presenting: deleting) { credential in
            Button("Löschen", role: .destructive) {
                Task { await model.deleteRemoteCredential(credential) }
            }
        } message: { _ in
            Text("Mit diesem Passkey lassen sich keine Anfragen mehr freigeben. Den Passkey auf dem iPhone entfernst du dort selbst.")
        }
        .alert("Passkey umbenennen",
               isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } }),
               presenting: renaming) { credential in
            TextField("Name", text: $newName)
            Button("Umbenennen") {
                let name = String(newName.trimmingCharacters(in: .whitespaces).prefix(40))
                guard !name.isEmpty, name != credential.name else { return }
                Task { await model.renameRemoteCredential(credential, to: name) }
            }
            Button("Abbrechen", role: .cancel) {}
        }
        .sheet(item: $enrollment) { link in
            OneTimeLinkSheet(
                title: "Passkey hinzufügen",
                instructions: "Scanne den Code mit der Kamera des iPhones. Die Seite öffnet sich in deinem Tailnet; dort legst du mit Face ID einen Passkey für die Fernfreigabe an. Tailscale muss auf dem iPhone aktiv sein.",
                link: link,
                items: { remote in remote?.credentials.map { ($0.id, $0.name) } ?? [] },
                success: { "Passkey „\($0)“ hinzugefügt." },
                renew: { [model] in await model.enrollRemote() },
                onClose: { enrollment = nil }
            )
            .environmentObject(model)
        }
    }

    private func enroll() async {
        working = true
        defer { working = false }
        let known = Set(model.status.remote?.credentials.map(\.id) ?? [])
        guard let link = await model.enrollRemote() else { return }
        enrollment = OneTimeLink(link, known: known)
    }
}

/// One-time link for passkey enrollment or app pairing.
struct OneTimeLink: Identifiable {
    let id = UUID()
    let url: String
    let deadline: Date
    /// Ids before the link was made; a new id in the status means the iPhone finished.
    let known: Set<String>

    init(_ link: (url: String, expiresIn: Int), known: Set<String>) {
        url = link.url
        deadline = Date().addingTimeInterval(TimeInterval(link.expiresIn))
        self.known = known
    }
}

/// QR code of a one-time link (passkey enrollment or app pairing); closes itself once the new item shows up in the status.
struct OneTimeLinkSheet: View {
    @EnvironmentObject private var model: AppModel
    let title: String
    let instructions: String
    /// Ids and names of what the iPhone adds (passkeys or devices) in a status.
    let items: (RemoteStatus?) -> [(id: String, name: String)]
    /// Success text for the new item's name.
    let success: (String) -> String
    let renew: @MainActor () async -> (url: String, expiresIn: Int)?
    let onClose: () -> Void
    @State private var url: String
    @State private var deadline: Date
    private let known: Set<String>
    @State private var added: String?
    @State private var copied = false
    @State private var renewing = false

    init(title: String, instructions: String, link: OneTimeLink,
         items: @escaping (RemoteStatus?) -> [(id: String, name: String)], success: @escaping (String) -> String,
         renew: @escaping @MainActor () async -> (url: String, expiresIn: Int)?, onClose: @escaping () -> Void) {
        self.title = title
        self.instructions = instructions
        self.items = items
        self.success = success
        self.renew = renew
        self.onClose = onClose
        _url = State(initialValue: link.url)
        _deadline = State(initialValue: link.deadline)
        known = link.known
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(title, systemImage: "iphone")
                .font(.title2.weight(.semibold))
            if let added {
                Label(success(added), systemImage: "checkmark.circle.fill")
                    .font(.title3)
                    .foregroundStyle(.green)
                    .frame(maxWidth: .infinity, minHeight: 200)
            } else {
                Text(instructions)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    QRCodeView(text: url, size: 220)
                    Spacer()
                }
                HStack(alignment: .top) {
                    Text(url)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button(copied ? "Kopiert" : "Kopieren") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(url, forType: .string)
                        copied = true
                    }
                    .controlSize(.small)
                }
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let remaining = Int(deadline.timeIntervalSince(context.date).rounded(.up))
                    if remaining > 0 {
                        Text("Gültig noch \(formatClock(remaining)) · nur einmal verwendbar")
                            .font(.callout.monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else {
                        HStack {
                            Label("Abgelaufen.", systemImage: "clock.badge.exclamationmark")
                                .foregroundStyle(.orange)
                            Button("Neuen Code erzeugen …") { Task { await renewLink() } }
                                .disabled(renewing || !model.brokerRunning)
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button(added == nil ? "Abbrechen" : "Fertig", action: onClose)
                    .keyboardShortcut(added == nil ? .cancelAction : .defaultAction)
            }
        }
        .padding(24)
        .frame(width: 480)
        .onChange(of: model.status.remote) { _, remote in
            guard added == nil, let new = items(remote).first(where: { !known.contains($0.id) }) else { return }
            added = new.name
            model.show(success(new.name), .success)
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                onClose()
            }
        }
    }

    private func renewLink() async {
        renewing = true
        defer { renewing = false }
        guard let link = await renew() else { return }
        url = link.url
        deadline = Date().addingTimeInterval(TimeInterval(link.expiresIn))
        copied = false
    }
}

/// Detail column: Tailscale address, forwarding, iPhone app with APNs, ntfy (optional) and test push. Saving needs Touch ID.
struct RemoteSetupView: View {
    @EnvironmentObject private var model: AppModel
    @State private var draft = Draft(nil)
    @State private var baseline = Draft(nil)
    @State private var token = ""
    @State private var clearToken = false
    @State private var prepared = false
    @State private var saving = false
    @State private var testing = false
    @State private var confirmHostChange = false
    @State private var confirmDisable = false
    @State private var detecting = false
    @State private var tailscaleNote: String?
    @State private var serving = false
    @State private var serveResult: ServeResult?

    private struct Draft: Equatable {
        var host: String
        var port: String
        var server: String
        var topic: String

        init(_ remote: RemoteStatus?) {
            host = remote?.host ?? ""
            port = String(remote?.port ?? 47124)
            server = remote?.ntfyServer ?? "https://ntfy.sh"
            topic = remote?.ntfyTopic ?? randomTopic()
        }
    }

    private struct ServeResult {
        let ok: Bool
        let text: String
        let output: String
        let link: URL?
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Fernfreigabe").font(.title2.weight(.semibold))
                        Text("Bittet ein Agent über „request_access“ um Zugriff, meldet Finksafe das ans iPhone: per Apple-Push an die Finksafe-App, dort gibst du mit Face ID frei – oder per ntfy mit einem Link zur Freigabeseite in deinem Tailnet, dort mit dem Passkey. Freigegeben werden genau die angefragten Einträge für die angefragte Zeit – höchstens 60 Minuten.")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Label(stateText, systemImage: stateSymbol)
                            .font(.callout)
                            .foregroundStyle(isReady ? Color.green : Color.secondary)
                    }
                    if let remote {
                        LabeledContent("Freigabeseite") {
                            Text(remote.origin).textSelection(.enabled)
                        }
                    }
                }

                Section {
                    TextField("Tailscale-Adresse", text: $draft.host, prompt: Text("mac.tailnet.ts.net"))
                    HStack {
                        Button("Von Tailscale übernehmen") { Task { await detectHost() } }
                            .disabled(detecting)
                        if detecting { ProgressView().controlSize(.small) }
                        Spacer()
                    }
                    if let tailscaleNote {
                        Text(tailscaleNote).font(.caption).foregroundStyle(.orange)
                    }
                    TextField("HTTPS-Port", text: $draft.port, prompt: Text("47124"))
                } header: {
                    Text("Tailscale")
                } footer: {
                    Text("Die Freigabeseite ist nur im Tailnet erreichbar. Ändert sich die Adresse, werden die Passkeys gelöscht – sie sind an die Adresse gebunden.")
                }

                Section("Tailscale-Weiterleitung") {
                    Text("Tailscale leitet die Adresse im Tailnet an die Freigabeseite des Brokers auf diesem Mac weiter. Einmal einrichten genügt; die Weiterleitung bleibt bestehen.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let remote {
                        Text("tailscale " + serveArguments(remote).joined(separator: " "))
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                    HStack {
                        Button("Tailscale-Weiterleitung einrichten") { Task { await serve() } }
                            .disabled(serving || remote == nil || dirty)
                        if serving { ProgressView().controlSize(.small) }
                        Spacer()
                        if remote == nil || dirty {
                            Text("Zuerst sichern.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if let serveResult {
                        Label(serveResult.text, systemImage: serveResult.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(serveResult.ok ? Color.green : Color.orange)
                        if !serveResult.output.isEmpty {
                            Text(serveResult.output)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 6).fill(Color(nsColor: .textBackgroundColor)))
                        }
                        if let link = serveResult.link {
                            Link("Link aus der Ausgabe öffnen", destination: link)
                        }
                    }
                }

                if let remote {
                    IPhoneAppSections(remote: remote)
                }

                Section {
                    TextField("ntfy-Server", text: $draft.server, prompt: Text("https://ntfy.sh"))
                    HStack {
                        TextField("Thema", text: $draft.topic, prompt: Text("leer = ntfy aus"))
                        if draft.topic.trimmingCharacters(in: .whitespaces).isEmpty {
                            Text("ntfy aus").font(.caption).foregroundStyle(.secondary)
                            Button("Einschalten") { draft.topic = randomTopic() }
                                .controlSize(.small)
                        } else {
                            Button("Neu erzeugen") { draft.topic = randomTopic() }
                                .controlSize(.small)
                            Button("Ausschalten") { draft.topic = "" }
                                .controlSize(.small)
                        }
                    }
                    SecureField("Zugangstoken (optional)", text: tokenBinding, prompt: Text(tokenPrompt))
                    if remote?.ntfyTokenSet == true {
                        HStack {
                            if clearToken {
                                Text("wird beim Sichern entfernt").font(.caption).foregroundStyle(.orange)
                                Button("Rückgängig") { clearToken = false }.controlSize(.small)
                            } else {
                                Button("Token entfernen", role: .destructive) {
                                    clearToken = true
                                    token = ""
                                }
                                .controlSize(.small)
                            }
                            Spacer()
                        }
                    }
                } header: {
                    Text("Benachrichtigung (ntfy, optional)")
                } footer: {
                    Text("Leeres Thema = ntfy aus. Das Thema wirkt wie ein Passwort: Wer es kennt, liest die Hinweise mit. Die Nachricht nennt nur den Agenten und die Anzahl der Einträge, keine Namen und keine Begründung.")
                }

                if let remote, !remote.ntfyTopic.isEmpty {
                    Section("iPhone abonnieren") {
                        HStack(alignment: .top, spacing: 16) {
                            QRCodeView(text: remote.subscribeURL, size: 140)
                            VStack(alignment: .leading, spacing: 8) {
                                Text("In der ntfy-App auf dem iPhone „+“ tippen und dieses Thema abonnieren\(remote.ntfyServer.hasPrefix("https://ntfy.sh") ? "" : " (mit „Anderen Server verwenden“)") – oder den Code mit der Kamera scannen:")
                                    .fixedSize(horizontal: false, vertical: true)
                                Text(remote.subscribeURL)
                                    .font(.callout.monospaced())
                                    .textSelection(.enabled)
                                HStack {
                                    Button("Testnachricht senden") { Task { await testPush() } }
                                        .disabled(testing || !model.brokerRunning)
                                    if testing { ProgressView().controlSize(.small) }
                                }
                                if dirty {
                                    Text("Verwendet die gesicherten Einstellungen.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)

            Divider()
            HStack {
                if remote != nil {
                    Button("Fernfreigabe ausschalten …", role: .destructive) { confirmDisable = true }
                        .disabled(saving || !model.brokerRunning)
                }
                Spacer()
                if saving { ProgressView().controlSize(.small) }
                Button("Sichern") { Task { await save() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(saving || (remote != nil && !dirty) || !complete || !model.brokerRunning)
            }
            .padding(16)
        }
        .onAppear {
            guard !prepared else { return }
            prepared = true
            load(remote)
        }
        .onChange(of: model.status.remote) { _, remote in
            if !dirty { load(remote) }
        }
        .confirmationDialog("Adresse ändern?", isPresented: $confirmHostChange) {
            Button("Ändern und Passkeys löschen", role: .destructive) { Task { await performSave() } }
        } message: {
            Text("Die Passkeys sind an die bisherige Adresse gebunden und werden gelöscht. Danach das iPhone neu hinzufügen. Gekoppelte iPhone-Apps erreichen den Mac nur noch, wenn die Tailscale-Weiterleitung auf die neue Adresse zeigt.")
        }
        .confirmationDialog("Fernfreigabe ausschalten?", isPresented: $confirmDisable) {
            Button("Ausschalten", role: .destructive) { Task { await model.disableRemote() } }
        } message: {
            Text("Einstellungen, alle Passkeys, gekoppelten iPhones und die Apple-Push-Einstellungen werden gelöscht. Die Tailscale-Weiterleitung bleibt bestehen; entfernen mit „tailscale serve --https=\(remote?.port ?? 47124) off“.")
        }
    }

    private var remote: RemoteStatus? { model.status.remote }

    private var isReady: Bool { remote.map { !$0.credentials.isEmpty || !$0.devices.isEmpty } ?? false }

    private var stateText: String {
        guard let remote else { return "Nicht eingerichtet." }
        guard isReady else { return "Noch kein iPhone – unten „iPhone koppeln …“ oder links „Passkey hinzufügen …“." }
        var parts: [String] = []
        if !remote.devices.isEmpty {
            parts.append(remote.devices.count == 1 ? "1 iPhone-App" : "\(remote.devices.count) iPhone-Apps")
        }
        if !remote.credentials.isEmpty {
            parts.append(remote.credentials.count == 1 ? "1 Passkey" : "\(remote.credentials.count) Passkeys")
        }
        return "Bereit · " + parts.joined(separator: " · ")
    }

    private var stateSymbol: String { isReady ? "checkmark.circle.fill" : "circle.dashed" }

    private var dirty: Bool { draft != baseline || !token.isEmpty || clearToken }

    private var host: String {
        var host = draft.host.trimmingCharacters(in: .whitespaces).lowercased()
        if host.hasSuffix(".") { host.removeLast() }
        return host
    }

    private var port: Int? { Int(draft.port.trimmingCharacters(in: .whitespaces)) }

    /// An empty ntfy topic is allowed: ntfy off.
    private var complete: Bool {
        !host.isEmpty && port != nil && !draft.server.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private var tokenPrompt: String {
        if clearToken { return "wird entfernt" }
        return remote?.ntfyTokenSet == true ? "unverändert" : "nur für geschützte Themen"
    }

    private var tokenBinding: Binding<String> {
        Binding(get: { token }, set: { value in
            token = value
            if !value.isEmpty { clearToken = false }
        })
    }

    private func load(_ remote: RemoteStatus?) {
        let next = Draft(remote)
        draft = next
        baseline = next
        token = ""
        clearToken = false
    }

    private func save() async {
        if let remote, remote.host != host, !remote.credentials.isEmpty {
            confirmHostChange = true
            return
        }
        await performSave()
    }

    private func performSave() async {
        guard let port else { return }
        saving = true
        defer { saving = false }
        let change: AppModel.TokenChange = !token.isEmpty ? .set(token) : clearToken ? .clear : .keep
        let saved = await model.saveRemote(host: host, port: port,
                                           ntfyServer: draft.server.trimmingCharacters(in: .whitespaces),
                                           ntfyTopic: draft.topic.trimmingCharacters(in: .whitespaces),
                                           ntfyToken: change)
        if saved { load(model.status.remote) }
    }

    private func testPush() async {
        testing = true
        defer { testing = false }
        await model.testPush()
    }

    private func detectHost() async {
        detecting = true
        defer { detecting = false }
        switch await Tailscale.dnsName() {
        case .success(let name):
            draft.host = name
            tailscaleNote = nil
        case .failure(let failure):
            tailscaleNote = failure.message
        }
    }

    private func serveArguments(_ remote: RemoteStatus) -> [String] {
        ["serve", "--bg", "--https=\(remote.port)", "http://127.0.0.1:\(remote.approvalPort)"]
    }

    private func serve() async {
        guard let remote else { return }
        serving = true
        defer { serving = false }
        serveResult = nil
        guard let output = await Tailscale.run(serveArguments(remote), timeout: 30) else {
            serveResult = ServeResult(ok: false, text: Tailscale.missingMessage, output: "", link: nil)
            return
        }
        let text: String
        if output.timedOut {
            text = "Tailscale wartet auf eine Bestätigung – vermutlich muss „Serve“ im Tailnet erst freigeschaltet werden (Link unten). Danach erneut einrichten."
        } else if output.exitCode == 0 {
            text = "Weiterleitung eingerichtet: \(remote.origin)"
        } else {
            text = "Weiterleitung fehlgeschlagen (Exit \(output.exitCode))."
        }
        serveResult = ServeResult(ok: output.exitCode == 0 && !output.timedOut, text: text,
                                  output: output.text, link: firstLink(in: output.text))
    }

    private func firstLink(in text: String) -> URL? {
        let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue)
        let range = NSRange(text.startIndex..., in: text)
        return detector?.matches(in: text, range: range).compactMap(\.url).first { $0.scheme == "https" }
    }
}

/// One banner row per pending request, at the top of the detail area. Command requests open the approval sheet.
struct PendingRequestBanner: View {
    @EnvironmentObject private var model: AppModel
    @State private var working: Set<String> = []
    @State private var shownCommand: String?

    var body: some View {
        VStack(spacing: 0) {
            ForEach(model.status.pendingRequests) { request in
                row(request)
            }
        }
        .sheet(isPresented: Binding(get: { shownCommand != nil }, set: { if !$0 { shownCommand = nil } })) {
            if let id = shownCommand {
                CommandApprovalSheet(requestID: id).environmentObject(model)
            }
        }
    }

    private func row(_ request: PendingRequest) -> some View {
        HStack(spacing: 12) {
            Image(systemName: request.command == nil ? "hand.raised.fill" : "terminal.fill")
                .font(.title2)
                .foregroundStyle(.white)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(title(request))
                        .fontWeight(.medium)
                        .lineLimit(2)
                    if request.agentVerified {
                        Label("bestätigt", systemImage: "checkmark.seal.fill")
                            .font(.caption)
                            .help("Der Agent hat sich mit einem Agentenschlüssel ausgewiesen.")
                    }
                }
                if !request.reason.isEmpty {
                    Text("„\(request.reason)“").font(.callout).lineLimit(2)
                }
                Text("Läuft ab in \(formatClock(request.expiresIn))")
                    .font(.caption.monospacedDigit())
                    .opacity(0.85)
            }
            .foregroundStyle(.white)
            Spacer()
            if working.contains(request.id) { ProgressView().controlSize(.small) }
            Group {
                Button("Ablehnen") {
                    Task { await run(request) { await model.denyRequest(request) } }
                }
                if request.command != nil {
                    Button("Ansehen …") { shownCommand = request.id }
                } else {
                    Button("Freigeben …") {
                        Task { await run(request) { await model.approveRequest(request) } }
                    }
                }
            }
            .disabled(working.contains(request.id) || !model.brokerRunning)
        }
        .padding(12)
        .background(Color.orange.gradient)
        .overlay(alignment: .bottom) { Divider() }
    }

    private func title(_ request: PendingRequest) -> String {
        if let command = request.command {
            return "\(request.agentName) möchte einen Befehl ausführen: \(command.program) für \(command.entryName)"
        }
        return "\(request.agentName) bittet um Freigabe: \(request.entryNames.joined(separator: ", ")) · \(request.minutes) Min."
    }

    private func run(_ request: PendingRequest, _ action: () async -> Void) async {
        working.insert(request.id)
        defer { working.remove(request.id) }
        await action()
    }
}

/// QR code rendered with CoreImage, cached per text (the status poll re-renders every second).
struct QRCodeView: View {
    let text: String
    var size: CGFloat = 180

    @MainActor private static var cache: [String: NSImage] = [:]

    var body: some View {
        if let image = Self.image(text) {
            Image(nsImage: image)
                .interpolation(.none)
                .resizable()
                .frame(width: size, height: size)
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.white))
        }
    }

    @MainActor private static func image(_ text: String) -> NSImage? {
        if let cached = cache[text] { return cached }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        let image = NSImage(cgImage: cgImage, size: scaled.extent.size)
        if cache.count > 8 { cache.removeAll() }
        cache[text] = image
        return image
    }
}

/// The Tailscale CLI, wherever it is installed.
enum Tailscale {
    static let candidates = [
        "/usr/local/bin/tailscale",
        "/opt/homebrew/bin/tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ]

    static let missingMessage = "Tailscale-Programm nicht gefunden – Tailscale installieren oder die Kommandozeile in den Tailscale-Einstellungen aktivieren."

    struct Output: Sendable {
        let exitCode: Int32
        let text: String
        let timedOut: Bool
    }

    struct Failure: Error {
        let message: String
    }

    static var executable: URL? {
        candidates.first { FileManager.default.isExecutableFile(atPath: $0) }.map { URL(fileURLWithPath: $0) }
    }

    /// Runs the CLI off the main thread; nil if it is not installed. Killed after `timeout` seconds
    /// (`serve` keeps waiting while Serve is not enabled for the tailnet). `mergeErrors` puts stderr into `text`.
    static func run(_ arguments: [String], timeout: TimeInterval, mergeErrors: Bool = true) async -> Output? {
        guard let executable else { return nil }
        return await Task.detached {
            let process = Process()
            process.executableURL = executable
            process.arguments = arguments
            let pipe = Pipe()
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = pipe
            process.standardError = mergeErrors ? pipe : FileHandle.nullDevice
            do {
                try process.run()
            } catch {
                return Output(exitCode: -1, text: error.localizedDescription, timedOut: false)
            }
            let killer = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            killer.cancel()
            let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return Output(exitCode: process.terminationStatus, text: text,
                          timedOut: process.terminationReason == .uncaughtSignal)
        }.value
    }

    /// `.Self.DNSName` from `tailscale status --json`, without the trailing dot.
    static func dnsName() async -> Result<String, Failure> {
        guard let output = await run(["status", "--json"], timeout: 10, mergeErrors: false) else {
            return .failure(Failure(message: missingMessage))
        }
        guard let json = (try? JSONSerialization.jsonObject(with: Data(output.text.utf8))) as? [String: Any] else {
            return .failure(Failure(message: "Tailscale antwortet nicht (Exit \(output.exitCode)) – läuft Tailscale?"))
        }
        var name = ((json["Self"] as? [String: Any])?["DNSName"] as? String ?? "").lowercased()
        if name.hasSuffix(".") { name.removeLast() }
        guard !name.isEmpty else {
            let state = json["BackendState"] as? String ?? "unbekannt"
            return .failure(Failure(message: "Tailscale ist nicht verbunden (Status „\(state)“)."))
        }
        return .success(name)
    }
}

/// "finksafe-" + 22 base64url characters (16 random bytes), like the broker's `RemoteSettings.randomTopic()`.
func randomTopic() -> String {
    var generator = SystemRandomNumberGenerator()
    let bytes = (0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    let base64 = Data(bytes).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "finksafe-" + base64
}
