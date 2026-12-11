import SwiftUI

/// A pending agent request: who, why, then what (entries and duration, or a command); deny or approve with Face ID.
struct RequestCard: View {
    @Environment(AppModel.self) private var model
    let request: DeviceStatus.Request

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: request.kind == .command ? "terminal.fill" : "sparkles")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 32, height: 32)
                    .background(Color.orange.gradient, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                VStack(alignment: .leading, spacing: 1) {
                    Text(request.agent.name)
                        .font(.headline)
                        .lineLimit(1)
                    if request.agent.verified {
                        VerifiedBadge()
                    } else if let client = request.agent.client, !client.isEmpty {
                        Text(client)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 8)
                CountdownBadge(deadline: model.deadline(request.expiresIn))
                    .accessibilityLabel("Läuft ab in")
            }

            if !request.reason.isEmpty {
                Text(request.reason)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, 12)
                    .overlay(alignment: .leading) {
                        Capsule().fill(Color.orange.opacity(0.5)).frame(width: 3)
                    }
            }

            switch request.kind {
            case .access:
                accessDetails
                RequestActions(request: request)
            case .command:
                if let command = request.command {
                    CommandDetails(command: command, plugin: request.entries.first?.plugin)
                } else {
                    // Never approve what cannot be shown.
                    Label("Der Befehl kann nicht angezeigt werden. Ist Finksafe auf dem iPhone aktuell?",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                }
                CommandActions(request: request)
            }
        }
        .padding(.vertical, 6)
    }

    private var accessDetails: some View {
        Group {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(request.entries) { entry in
                    HStack(spacing: 10) {
                        Image(systemName: "key.fill")
                            .font(.footnote)
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 18)
                        Text(entry.name)
                            .font(.subheadline.weight(.medium))
                        Spacer(minLength: 8)
                        Text(entry.plugin)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            HStack(spacing: 10) {
                Image(systemName: "clock")
                    .frame(width: 18)
                Text("\(request.minutes) Minuten Zugriff")
            }
            .font(.subheadline)
            .foregroundStyle(.secondary)
        }
    }
}

/// Entry, the command exactly as it will run, where the secret goes, folder, risks.
private struct CommandDetails: View {
    let command: DeviceStatus.Command
    let plugin: String?

    /// Risks that can leak the secret; the rest are warnings.
    private static let severe: Set<String> = ["shell", "reader", "network", "custom_injection"]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: "key.fill")
                    .font(.footnote)
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 18)
                Text(command.entryName)
                    .font(.subheadline.weight(.medium))
                Spacer(minLength: 8)
                if let label = command.tool ?? plugin, !label.isEmpty {
                    Text(label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            CommandText(text: Self.line(command.argvDisplay))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .accessibilityLabel("Befehl: \(command.argvDisplay.joined(separator: " "))")

            VStack(alignment: .leading, spacing: 6) {
                if !command.envKeys.isEmpty {
                    detail("list.bullet.rectangle", "Umgebungsvariablen: " + command.envKeys.sorted().joined(separator: ", "))
                }
                if command.stdin {
                    detail("arrow.right.to.line", "Standardeingabe")
                }
                if !command.files.isEmpty {
                    detail("doc", (command.files.count == 1 ? "Temporäre Datei: " : "Temporäre Dateien: ")
                        + command.files.sorted().joined(separator: ", "))
                }
                if command.envKeys.isEmpty, !command.stdin, command.files.isEmpty {
                    detail("minus.circle", "Kein Geheimnis übergeben")
                }
                if let cwd = command.cwd, !cwd.isEmpty {
                    detail("folder", "Ordner: " + cwd)
                }
            }
            .font(.subheadline)
            .foregroundStyle(.secondary)

            ForEach(Array(warnings.enumerated()), id: \.offset) { _, risk in
                riskRow(risk)
            }
        }
    }

    /// Risks from the Mac plus the persists warning when the Mac did not list it as a risk.
    private var warnings: [DeviceStatus.Risk] {
        var risks = command.risks
        if let persists = command.persists, !persists.isEmpty, !risks.contains(where: { $0.code == "persists" }) {
            risks.append(DeviceStatus.Risk(code: "persists",
                                           text: "Speichert die Anmeldung in \(persists) – dort kann ein Agent sie lesen"))
        }
        return risks
    }

    private func detail(_ symbol: String, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: symbol)
                .frame(width: 18)
            Text(text)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func riskRow(_ risk: DeviceStatus.Risk) -> some View {
        let tint: Color = Self.severe.contains(risk.code) ? .red : .orange
        return HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .frame(width: 18)
            Text(risk.text)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .font(.subheadline.weight(.medium))
        .foregroundStyle(tint)
        .padding(10)
        .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    /// Arguments separated by spaces; arguments with spaces or quotes in single quotes so their boundaries stay visible.
    static func line(_ argv: [String]) -> String {
        argv.map { argument in
            let plain = !argument.isEmpty && argument.unicodeScalars.allSatisfy {
                !CharacterSet.whitespacesAndNewlines.contains($0) && !"'\"\\$`;&|<>()*?!#".unicodeScalars.contains($0)
            }
            return plain ? argument : "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        .joined(separator: " ")
    }
}

/// Monospaced command, wrapped without hyphens (SwiftUI's Text hyphenates German text): it must read exactly as it runs.
private struct CommandText: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UILabel {
        let label = UILabel()
        label.numberOfLines = 0
        label.textColor = .label
        label.adjustsFontForContentSizeCategory = true
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return label
    }

    func updateUIView(_ label: UILabel, context: Context) {
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineBreakMode = .byWordWrapping
        paragraph.hyphenationFactor = 0
        // 13 pt = footnote at the default size; scaled with Dynamic Type.
        let font = UIFontMetrics(forTextStyle: .footnote).scaledFont(for: .monospacedSystemFont(ofSize: 13, weight: .regular))
        label.attributedText = NSAttributedString(string: text, attributes: [.font: font, .paragraphStyle: paragraph])
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView label: UILabel, context: Context) -> CGSize? {
        let width = proposal.width ?? .greatestFiniteMagnitude
        let fitted = label.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude))
        return CGSize(width: min(width, fitted.width), height: ceil(fitted.height))
    }
}

private struct RequestActions: View {
    @Environment(AppModel.self) private var model
    let request: DeviceStatus.Request

    var body: some View {
        let busy = model.isBusy(AppModel.approveKey(request.id)) || model.isBusy("deny:" + request.id)
        // Side by side when the approve label fits, else stacked.
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                DenyButton(request: request).frame(width: 120)
                approveButton
            }
            VStack(spacing: 10) {
                approveButton
                DenyButton(request: request)
            }
        }
        .controlSize(.large)
        .disabled(busy)
    }

    private var approveButton: some View {
        Button {
            Task { await model.approve(request) }
        } label: {
            HStack(spacing: 6) {
                if model.isBusy(AppModel.approveKey(request.id)) { ProgressView().tint(.white) } else { Image(systemName: "faceid") }
                Text("Mit Face ID freigeben")
                    .lineLimit(1)
                    .fixedSize()
            }
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
    }
}

/// „Einmal ausführen“, „Ausführen und merken“ (both Face ID), „Ablehnen“.
private struct CommandActions: View {
    @Environment(AppModel.self) private var model
    let request: DeviceStatus.Request

    var body: some View {
        let busy = model.isBusy(AppModel.approveKey(request.id)) || model.isBusy(AppModel.approveKey(request.id, remember: true))
            || model.isBusy("deny:" + request.id)
        VStack(spacing: 10) {
            approveButton(remember: false)
                .buttonStyle(.borderedProminent)
            approveButton(remember: true)
                .buttonStyle(.bordered)
            DenyButton(request: request)
            Text("Gemerkte Befehle laufen ohne Rückfrage, solange der Eintrag freigegeben ist.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .controlSize(.large)
        .disabled(busy)
    }

    private func approveButton(remember: Bool) -> some View {
        Button {
            Task { await model.approve(request, remember: remember) }
        } label: {
            HStack(spacing: 6) {
                if model.isBusy(AppModel.approveKey(request.id, remember: remember)) {
                    ProgressView().tint(remember ? nil : .white)
                } else {
                    Image(systemName: "faceid")
                }
                Text(remember ? "Ausführen und merken" : "Einmal ausführen")
                    .lineLimit(1)
            }
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity)
        }
        .disabled(request.command == nil)
    }
}

private struct DenyButton: View {
    @Environment(AppModel.self) private var model
    let request: DeviceStatus.Request

    var body: some View {
        Button(role: .destructive) {
            Task { await model.deny(request.id) }
        } label: {
            Group {
                if model.isBusy("deny:" + request.id) { ProgressView() } else { Text("Ablehnen") }
            }
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .tint(.red)
    }
}

/// A request opened from a notification. With `focus.approve` Face ID starts right away (access requests only:
/// a command must be read before it is allowed).
struct RequestSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let focus: AppModel.RequestFocus
    @State private var approvalStarted = false
    @State private var seen = false

    private var request: DeviceStatus.Request? {
        model.status?.pending.first { $0.id == focus.id }
    }

    var body: some View {
        NavigationStack {
            Group {
                if let request {
                    ScrollView {
                        RequestCard(request: request)
                            .padding(18)
                            .background(Color(.secondarySystemGroupedBackground),
                                        in: RoundedRectangle(cornerRadius: 22, style: .continuous))
                            .padding()
                    }
                } else if model.status == nil {
                    ProgressView("Anfrage wird geladen …")
                } else {
                    ContentUnavailableView("Anfrage nicht mehr offen", systemImage: "checkmark.circle",
                                           description: Text("Sie wurde schon beantwortet oder ist abgelaufen."))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(.systemGroupedBackground))
            .navigationTitle(request?.kind == .command ? "Befehl angefragt" : "Freigabe angefragt")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Schließen") { dismiss() }
                }
            }
        }
        .presentationDetents(request?.kind == .command ? [.large] : [.medium, .large])
        .task(id: request?.id) {
            guard let request else {
                // Answered here (or elsewhere) after it was shown: nothing left to do.
                if seen { dismiss() }
                return
            }
            seen = true
            if focus.approve, request.kind == .access, !approvalStarted {
                approvalStarted = true
                await model.approve(request)
            }
        }
    }
}
