import SwiftUI

/// First start: explains where the QR code comes from, scans or pastes the link, then pairs.
struct PairingView: View {
    @Environment(AppModel.self) private var model
    @State private var scanning = false
    @State private var name = UIDevice.current.name
    @State private var pasteFailed = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 28) {
                    header
                    if let link = model.pairLink {
                        confirmation(link)
                    } else {
                        emergency
                        steps
                        actions
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 24)
            }
            .background(Color(.systemGroupedBackground))
            .sheet(isPresented: $scanning) {
                ScannerSheet()
            }
            .alert("Kein Kopplungslink", isPresented: $pasteFailed) {
                Button("OK") {}
            } message: {
                Text("In der Zwischenablage liegt kein Link der Form finksafe://pair?… Kopiere ihn am Mac aus dem Kopplungsfenster.")
            }
        }
    }

    private var header: some View {
        VStack(spacing: 14) {
            Image(systemName: "key.fill")
                .font(.system(size: 40, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 88, height: 88)
                .background(Color.accentColor.gradient, in: RoundedRectangle(cornerRadius: 22, style: .continuous))
                .shadow(color: Color.accentColor.opacity(0.3), radius: 14, y: 6)
            Text("Finksafe")
                .font(.largeTitle.bold())
            Text("Gib Zugriffe für deine Agenten frei – von überall, mit Face ID.")
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(.top, 12)
    }

    /// The Not-Aus needs a pairing: greyed out until then.
    private var emergency: some View {
        VStack(spacing: 8) {
            EmergencyButton(enabled: false) {}
            Text("Mit Mac koppeln")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    private var steps: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Mit dem Mac koppeln")
                .font(.headline)
            step(1, "Öffne Finksafe auf dem Mac und wähle „Fernfreigabe“.")
            step(2, "Klicke im Abschnitt „iPhone-App“ auf „iPhone koppeln …“.")
            step(3, "Scanne den QR-Code oder öffne den Link auf diesem iPhone.")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(20)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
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

    private var actions: some View {
        VStack(spacing: 12) {
            Button {
                scanning = true
            } label: {
                Label("QR-Code scannen", systemImage: "qrcode.viewfinder")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)

            PasteButton(payloadType: String.self) { strings in
                Task { @MainActor in
                    if !model.handle(text: strings.first ?? "") { pasteFailed = true }
                }
            }
            .labelStyle(.titleAndIcon)
            .buttonBorderShape(.capsule)

            Text("Die Verbindung läuft über dein Tailnet. Freigaben unterschreibt ein Schlüssel, der den Secure Enclave dieses iPhones nie verlässt.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.top, 8)
        }
    }

    private func confirmation(_ link: PairLink) -> some View {
        let pairing = model.isBusy("pair")
        return VStack(spacing: 20) {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    Image(systemName: "laptopcomputer")
                        .font(.title2)
                        .foregroundStyle(Color.accentColor)
                        .frame(width: 36)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Koppeln mit")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(link.host)
                            .font(.headline)
                            .lineLimit(2)
                            .minimumScaleFactor(0.8)
                    }
                }
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    Text("Name dieses iPhones")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("iPhone", text: $name)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                    Text("So erscheint das iPhone auf dem Mac.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Divider()
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "faceid")
                        .font(.title2)
                        .foregroundStyle(Color.accentColor)
                        .frame(width: 36)
                    Text("Beim Koppeln fragt Face ID einmal nach. Damit bestätigst du den Freigabe-Schlüssel: Er bleibt im Secure Enclave dieses iPhones und unterschreibt nur nach Face ID.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(20)
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20, style: .continuous))

            Button {
                Task { await model.pair(link, name: name) }
            } label: {
                HStack {
                    if pairing { ProgressView().tint(.white) }
                    Text(pairing ? "Wird gekoppelt …" : "Koppeln")
                }
                .font(.headline)
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(pairing || name.trimmingCharacters(in: .whitespaces).isEmpty)

            Button("Abbrechen", role: .cancel) { model.pairLink = nil }
                .disabled(pairing)
        }
        .onChange(of: name) { _, new in
            if new.count > 40 { name = String(new.prefix(40)) }
        }
    }
}
