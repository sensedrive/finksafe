import SwiftUI

// MARK: Approval

/// Sheet for one pending command request; closes itself after a decision.
struct CommandApprovalSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let requestID: String
    @State private var working = false

    var body: some View {
        if let request = model.status.pendingRequests.first(where: { $0.id == requestID }), request.command != nil {
            CommandApprovalView(request: request, working: working) { decision in
                Task { await decide(request, decision) }
            }
        } else {
            VStack(spacing: 16) {
                ContentUnavailableView("Anfrage nicht mehr offen", systemImage: "clock.badge.xmark",
                                       description: Text("Sie wurde schon entschieden oder ist abgelaufen."))
                Button("Schließen") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(24)
            .frame(width: 420)
        }
    }

    private func decide(_ request: PendingRequest, _ decision: CommandApprovalView.Decision) async {
        working = true
        defer { working = false }
        switch decision {
        case .deny:
            await model.denyRequest(request)
            dismiss()
        case .once, .remember:
            if await model.approveCommand(request, remember: decision == .remember) { dismiss() }
        }
    }
}

/// The command exactly as it will run, where the entry's fields go, and the risks.
struct CommandApprovalView: View {
    enum Decision { case deny, once, remember }

    let request: PendingRequest
    var working = false
    let decide: (Decision) -> Void

    var body: some View {
        if let command = request.command {
            content(command)
        }
    }

    private func content(_ command: CommandRequest) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "terminal.fill")
                    .font(.title)
                    .foregroundStyle(.white)
                    .frame(width: 48, height: 48)
                    .background(RoundedRectangle(cornerRadius: 11).fill(Color.orange.gradient))
                VStack(alignment: .leading, spacing: 3) {
                    Text("Befehl ausführen?").font(.title2.weight(.semibold))
                    HStack(spacing: 6) {
                        Text("\(request.agentName) möchte mit „\(command.entryName)“ einen Befehl ausführen.")
                            .foregroundStyle(.secondary)
                        if request.agentVerified {
                            Image(systemName: "checkmark.seal.fill")
                                .foregroundStyle(.green)
                                .help("Der Agent hat sich mit einem Agentenschlüssel ausgewiesen.")
                        }
                    }
                }
            }
            if !request.reason.isEmpty {
                Text("„\(request.reason)“")
                    .italic()
                    .padding(.leading, 10)
                    .overlay(alignment: .leading) { Rectangle().fill(Color.secondary.opacity(0.4)).frame(width: 3) }
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("So wird er ausgeführt").font(.caption).foregroundStyle(.secondary)
                Text(command.commandLine)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color(nsColor: .textBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.secondary.opacity(0.25)))
            }
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                detailRow("Eintrag", command.entryName)
                detailRow("Werkzeug", command.tool ?? "kein Profil")
                detailRow("Zugangsdaten über", injection(command))
                detailRow("Verzeichnis", command.cwd ?? "–", monospaced: command.cwd != nil)
            }
            risks(command)
            Text("Gemerkte Befehle laufen später ohne Rückfrage, solange „\(command.entryName)“ freigegeben ist.")
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack {
                Text("Läuft ab in \(formatClock(request.expiresIn))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Ablehnen") { decide(.deny) }
                    .keyboardShortcut(.cancelAction)
                Button { decide(.remember) } label: { Label("Ausführen und merken", systemImage: "touchid") }
                Button { decide(.once) } label: { Label("Einmal ausführen", systemImage: "touchid") }
                    .buttonStyle(.borderedProminent)
            }
            .disabled(working)
        }
        .padding(22)
        .frame(width: 580)
    }

    private func detailRow(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
            Text(value)
                .font(monospaced ? .body.monospaced() : .body)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func injection(_ command: CommandRequest) -> String {
        var parts: [String] = []
        if !command.envKeys.isEmpty {
            parts.append((command.envKeys.count == 1 ? "Umgebungsvariable " : "Umgebungsvariablen ")
                         + command.envKeys.joined(separator: ", "))
        }
        if command.stdin { parts.append("Standardeingabe") }
        if !command.files.isEmpty {
            parts.append((command.files.count == 1 ? "temporäre Datei " : "temporäre Dateien ")
                         + command.files.joined(separator: ", "))
        }
        return parts.isEmpty ? "keine – der Befehl bekommt nichts aus dem Eintrag" : parts.joined(separator: "\n")
    }

    @ViewBuilder
    private func risks(_ command: CommandRequest) -> some View {
        let persistsRisk = command.persists.flatMap { place in
            command.risks.contains { $0.code == "persists" }
                ? nil : CommandRequest.Risk(code: "persists", text: "Speichert die Anmeldung in \(place) – dort kann ein Agent sie lesen")
        }
        let rows = command.risks + (persistsRisk.map { [$0] } ?? [])
        if rows.isEmpty {
            Label("Keine besonderen Risiken erkannt", systemImage: "checkmark.shield")
                .foregroundStyle(.green)
        } else {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(rows, id: \.self) { risk in
                    let color: Color = risk.severe ? .red : .orange
                    Label {
                        Text(risk.text).fixedSize(horizontal: false, vertical: true)
                    } icon: {
                        Image(systemName: risk.severe ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                    }
                    .foregroundStyle(color)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 7).fill(color.opacity(0.12)))
                }
            }
        }
    }
}

// MARK: Werkzeugkasten

/// Tool profiles from the broker's `toolbox` op. Kept by RootView so the list survives switching views.
@MainActor
final class ToolboxFeed: ObservableObject {
    @Published private(set) var tools: [ToolInfo] = []
    @Published var selection: ToolInfo.ID?
    @Published private(set) var loaded = false
    @Published private(set) var failed = false

    init() {}

    #if DEBUG
    init(preview tools: [ToolInfo], selection: ToolInfo.ID?) {
        self.tools = tools
        self.selection = selection
        loaded = true
    }
    #endif

    var selectedTool: ToolInfo? { tools.first { $0.id == selection } }

    func refresh(_ model: AppModel) async {
        if let tools = await model.toolbox() {
            self.tools = tools.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            failed = false
        } else {
            failed = true
        }
        loaded = true
    }
}

struct ToolboxListView: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var feed: ToolboxFeed

    var body: some View {
        List(selection: $feed.selection) {
            section("Installiert", feed.tools.filter(\.installed))
            section("Nicht installiert", feed.tools.filter { !$0.installed })
        }
        .overlay {
            if feed.tools.isEmpty {
                if feed.failed {
                    ContentUnavailableView("Werkzeugkasten nicht verfügbar", systemImage: "exclamationmark.triangle",
                                           description: Text("Der Broker hat die Werkzeuge nicht geliefert."))
                } else if feed.loaded {
                    ContentUnavailableView("Keine Werkzeuge", systemImage: "wrench.and.screwdriver")
                } else {
                    ProgressView()
                }
            }
        }
        .toolbar {
            ToolbarItem {
                Button {
                    Task { await feed.refresh(model) }
                } label: {
                    Label("Neu prüfen", systemImage: "arrow.clockwise")
                }
                .help("Erneut nachsehen, welche Werkzeuge installiert sind")
                .disabled(!model.brokerRunning)
            }
        }
        .task { await feed.refresh(model) }
    }

    @ViewBuilder
    private func section(_ title: String, _ tools: [ToolInfo]) -> some View {
        if !tools.isEmpty {
            Section(title) {
                ForEach(tools) { tool in
                    ToolRow(tool: tool).tag(tool.id)
                }
            }
        }
    }
}

struct ToolRow: View {
    let tool: ToolInfo

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: tool.installed ? "checkmark.circle.fill" : "circle.dashed")
                .foregroundStyle(tool.installed ? Color.green : Color.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(tool.name).lineLimit(1)
                Text(tool.binaries.joined(separator: " · "))
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            if !tool.entries.isEmpty {
                Text("\(tool.entries.count)")
                    .font(.caption.monospacedDigit())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(Color.accentColor.opacity(0.15)))
                    .help(tool.entries.count == 1 ? "1 passender Eintrag" : "\(tool.entries.count) passende Einträge")
            }
        }
        .padding(.vertical, 2)
    }
}

struct ToolDetailView: View {
    @EnvironmentObject private var model: AppModel
    let tool: ToolInfo

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 14) {
                    Image(systemName: "wrench.and.screwdriver")
                        .font(.title)
                        .frame(width: 56, height: 56)
                        .background(RoundedRectangle(cornerRadius: 12).fill(Color.secondary.opacity(0.15)))
                    VStack(alignment: .leading, spacing: 4) {
                        Text(tool.name).font(.title2.weight(.semibold)).textSelection(.enabled)
                        Text(tool.binaries.joined(separator: ", "))
                            .font(.callout.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                installState
                if let persists = tool.persists {
                    Label("Speichert die Anmeldung in \(persists) – dort kann ein Agent sie lesen.",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                fittingEntries
                if let help = tool.help {
                    section("So kommen die Zugangsdaten an") {
                        Text(help).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    }
                }
                if !tool.examples.isEmpty {
                    section("Beispiele") {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(tool.examples, id: \.self) { example in
                                let line = displayCommandLine(example)
                                HStack(spacing: 8) {
                                    Text(line).font(.callout.monospaced()).textSelection(.enabled)
                                    CopyButton(help: "Beispiel kopieren") { Clipboard.copy(line) }
                                }
                            }
                        }
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: 640, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    private var installState: some View {
        VStack(alignment: .leading, spacing: 8) {
            if tool.installed {
                Label("Installiert", systemImage: "checkmark.circle.fill").foregroundStyle(.green).fontWeight(.medium)
                if let path = tool.path {
                    Text(path).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                }
            } else {
                Label("Nicht installiert", systemImage: "xmark.circle").foregroundStyle(.orange).fontWeight(.medium)
                if let brew = tool.brewCommand {
                    HStack(spacing: 8) {
                        Text(brew)
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(RoundedRectangle(cornerRadius: 6).fill(Color(nsColor: .textBackgroundColor)))
                            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.secondary.opacity(0.25)))
                        CopyButton(help: "Befehl kopieren") { Clipboard.copy(brew) }
                    }
                    Text("Im Terminal ausführen, danach „Neu prüfen“.").font(.caption).foregroundStyle(.secondary)
                } else if let other = tool.install.sorted(by: { $0.key < $1.key }).first {
                    Text("Paket „\(other.value)“ (\(other.key))").foregroundStyle(.secondary)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.2)))
    }

    private var fittingEntries: some View {
        section("Passende Einträge") {
            if tool.entries.isEmpty {
                Text("Noch kein passender Eintrag im Tresor.").foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(tool.entries, id: \.self) { id in
                        let entry = model.status.entry(id)
                        HStack(spacing: 8) {
                            Avatar(name: entry?.name ?? id, size: 22)
                            Text(entry?.name ?? id)
                            if let entry, !entry.commands.isEmpty {
                                Text(entry.commands.count == 1 ? "1 gemerkter Befehl" : "\(entry.commands.count) gemerkte Befehle")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    private func section(_ title: String, @ViewBuilder _ content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            content()
        }
    }
}
