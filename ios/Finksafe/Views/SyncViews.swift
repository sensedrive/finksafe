import SwiftUI

/// Not a member yet: pick the synced folder, name this iPhone, ask to join.
struct SyncSetupView: View {
    @Environment(SyncModel.self) private var sync
    @Environment(AppModel.self) private var model
    @State private var picking = false
    @State private var name = ""

    var body: some View {
        let joining = sync.isBusy("join")
        Form {
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Image(systemName: "arrow.triangle.2.circlepath.icloud")
                        .font(.system(size: 34, weight: .semibold))
                        .foregroundStyle(Color.accentColor)
                    Text("Tresor auf dem iPhone")
                        .font(.title3.bold())
                    Text("Deine Rechner legen den Tresor verschlüsselt in einen gemeinsamen Ordner (iCloud Drive, Dropbox, Syncthing …). Das iPhone liest ihn dort – bearbeitet wird weiter am Rechner. Werte kopierst du nur mit Face ID.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 6)
            }

            Section {
                Button {
                    picking = true
                } label: {
                    LabeledContent {
                        Text(sync.folderName ?? "Wählen …")
                    } label: {
                        Label("Sync-Ordner", systemImage: "folder")
                    }
                }
                .foregroundStyle(.primary)
                TextField("Name dieses iPhones", text: $name)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
            } footer: {
                Text("Wähle in der Dateien-App denselben Ordner, den du am Mac unter „Synchronisation“ gewählt hast.")
            }

            if sync.problem == .notInitialized {
                Section {
                    Label(SyncProblem.notInitialized.text, systemImage: "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }

            Section {
                Button {
                    Task { await sync.join(name: name) }
                } label: {
                    HStack {
                        Spacer()
                        if joining { ProgressView() } else { Text("Beitritt anfragen").bold() }
                        Spacer()
                    }
                }
                .disabled(joining || sync.folderName == nil || name.trimmingCharacters(in: .whitespaces).isEmpty)
            } footer: {
                Text("Das iPhone erzeugt einen Schlüssel im Secure Enclave und legt eine Beitrittsanfrage in den Ordner. Ein Rechner im Verbund muss sie zulassen.")
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { result in
            if case .success(let url) = result { sync.choose(url) }
        }
        .onAppear {
            if name.isEmpty { name = model.pairing?.name ?? UIDevice.current.name }
        }
        .onChange(of: name) { _, new in
            if new.count > 40 { name = String(new.prefix(40)) }
        }
    }
}

/// Waiting for approval: the fingerprint to compare on the Mac.
struct JoinRequestView: View {
    @Environment(SyncModel.self) private var sync
    @State private var confirmCancel = false

    var body: some View {
        if let problem = sync.problem {
            SyncProblemView(problem: problem)
        } else if let config = sync.config {
            ScrollView {
                VStack(spacing: 24) {
                    VStack(spacing: 10) {
                        Text("Prüfcode dieses iPhones")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Text(config.fingerprint)
                            .font(.system(size: 34, weight: .bold, design: .monospaced))
                            .minimumScaleFactor(0.6)
                            .lineLimit(1)
                            .textSelection(.enabled)
                            .accessibilityIdentifier("fingerprint")
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 26)
                    .padding(.horizontal, 16)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20, style: .continuous))

                    VStack(alignment: .leading, spacing: 14) {
                        Text("Am Mac zulassen")
                            .font(.headline)
                        step(1, "Öffne Finksafe auf einem Rechner im Verbund und wähle „Synchronisation“.")
                        step(2, "Unter den Beitrittsanfragen steht „\(config.name)“. Vergleiche den Prüfcode dort mit diesem hier.")
                        step(3, "Stimmen beide überein, klicke „Zulassen …“. Weicht er ab, lehne die Anfrage ab.")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(20)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20, style: .continuous))

                    status

                    Button("Anfrage zurückziehen", role: .destructive) { confirmCancel = true }
                        .font(.subheadline)
                }
                .padding(20)
            }
            .background(Color(.systemGroupedBackground))
            .confirmationDialog("Anfrage zurückziehen?", isPresented: $confirmCancel, titleVisibility: .visible) {
                Button("Zurückziehen", role: .destructive) { sync.leave() }
            } message: {
                Text("Die Beitrittsanfrage wird aus dem Sync-Ordner gelöscht.")
            }
        }
    }

    @ViewBuilder
    private var status: some View {
        if sync.approved {
            Button {
                Task { await sync.acceptKey() }
            } label: {
                Label("Zugelassen – mit Face ID übernehmen", systemImage: "faceid")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(sync.isBusy("accept"))
        } else {
            HStack(spacing: 10) {
                ProgressView()
                Text("Warte auf die Zulassung …")
                    .foregroundStyle(.secondary)
            }
            .font(.subheadline)
        }
    }

    private func step(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("\(number)")
                .font(.subheadline.bold())
                .foregroundStyle(Color.accentColor)
                .frame(width: 26, height: 26)
                .background(Color.accentColor.opacity(0.14), in: Circle())
            Text(text)
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Settings › „Tresor synchronisieren“: setup or the membership of this iPhone.
struct SyncSettingsView: View {
    @Environment(SyncModel.self) private var sync
    @State private var picking = false
    @State private var confirmLeave = false

    var body: some View {
        Group {
            if let config = sync.config {
                Form {
                    Section("Dieses iPhone") {
                        LabeledContent("Name", value: config.name)
                        LabeledContent("Prüfcode") { Text(config.fingerprint).font(.body.monospaced()) }
                        LabeledContent("Geräte-ID") { Text(config.deviceID).font(.footnote.monospaced()) }
                        LabeledContent("Status", value: statusText)
                    }
                    Section {
                        LabeledContent("Ordner", value: sync.folderName ?? "nicht erreichbar")
                        if let lastRead = sync.lastRead {
                            LabeledContent("Zuletzt gelesen") { Text(lastRead, style: .relative) }
                        }
                        Button("Ordner neu wählen …") { picking = true }
                    } header: {
                        Text("Sync-Ordner")
                    } footer: {
                        Text("Nur nötig, wenn der Ordner verschoben wurde. Das iPhone bleibt Mitglied.")
                    }
                    Section {
                        Button(sync.phase == .waiting ? "Anfrage zurückziehen" : "Verbund verlassen …", role: .destructive) {
                            confirmLeave = true
                        }
                    } footer: {
                        Text("Löscht die Schlüssel auf diesem iPhone. Entferne das iPhone danach auch am Mac – erst dann wechselt der Tresorschlüssel.")
                    }
                }
                .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { result in
                    if case .success(let url) = result { sync.relocate(url) }
                }
                .confirmationDialog("Verbund verlassen?", isPresented: $confirmLeave, titleVisibility: .visible) {
                    Button("Verlassen", role: .destructive) { sync.leave() }
                } message: {
                    Text("Der Tresor ist danach auf diesem iPhone nicht mehr lesbar.")
                }
            } else {
                SyncSetupView()
            }
        }
        .navigationTitle("Tresor synchronisieren")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var statusText: String {
        if let problem = sync.problem { return problem.title }
        return sync.phase == .waiting ? "wartet auf Zulassung" : "Mitglied"
    }
}
