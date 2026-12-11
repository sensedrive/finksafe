import AppKit
import FinksafeUpdater
import SwiftUI

/// Compact accent-coloured pill in the sidebar footer while a newer release is known.
struct UpdatePill: View {
    @EnvironmentObject private var updates: UpdateModel

    var body: some View {
        if let release = updates.release {
            Button {
                updates.showSheet = true
            } label: {
                Label("Update \(release.version.description) verfügbar", systemImage: "arrow.down.circle.fill")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .foregroundStyle(.white)
                    .background(Capsule().fill(Color.accentColor))
            }
            .buttonStyle(.plain)
            .help("Details zum Update anzeigen")
        }
    }
}

struct UpdateSheet: View {
    @EnvironmentObject private var updates: UpdateModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let release = updates.release {
                header(release)
                notes(release)
                status
                Toggle("Automatisch nach Updates suchen", isOn: $updates.autoCheck)
                Divider()
                buttons(release)
            } else {
                Text("Kein Update verfügbar.").font(.title3)
                HStack {
                    Spacer()
                    Button("Schließen") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(24)
        .frame(width: 560)
    }

    private func header(_ release: ReleaseInfo) -> some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 48, height: 48)
            VStack(alignment: .leading, spacing: 2) {
                Text("Finksafe \(release.version.description)").font(.title2.weight(.semibold))
                Text(subtitle(release)).foregroundStyle(.secondary)
            }
        }
    }

    private func subtitle(_ release: ReleaseInfo) -> String {
        var text = "Installiert: \(updates.currentVersionText)"
        if let published = release.published { text += " · veröffentlicht \(formatDate(published))" }
        return text
    }

    private func notes(_ release: ReleaseInfo) -> some View {
        ScrollView {
            Group {
                if release.notes.isEmpty {
                    Text("Keine Versionshinweise.").foregroundStyle(.secondary)
                } else if let markdown = try? AttributedString(
                    markdown: release.notes,
                    options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)
                ) {
                    Text(markdown)
                } else {
                    Text(release.notes)
                }
            }
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
        }
        .frame(height: 220)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color(nsColor: .textBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.secondary.opacity(0.25)))
    }

    @ViewBuilder
    private var status: some View {
        if !updates.canInstall {
            Label("Diese Installation ist nicht mit einem Entwicklerzertifikat signiert – bitte manuell installieren.",
                  systemImage: "info.circle")
                .foregroundStyle(.secondary)
        }
        switch updates.state {
        case .downloading:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Wird heruntergeladen und geprüft …")
            }
        case .installing:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Wird installiert …")
            }
        case .ready:
            Label("Heruntergeladen und Signatur geprüft.", systemImage: "checkmark.seal.fill")
                .foregroundStyle(.green)
        case .failed(let message):
            Label(message, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
        default:
            EmptyView()
        }
    }

    private func buttons(_ release: ReleaseInfo) -> some View {
        HStack {
            Button("Release auf GitHub") { NSWorkspace.shared.open(release.pageURL) }
            if updates.downloadedApp != nil {
                Button("Im Finder zeigen") { updates.showInFinder() }
            }
            Spacer()
            Button("Später") { dismiss() }
                .keyboardShortcut(.cancelAction)
            if updates.canInstall {
                if updates.downloadedApp != nil {
                    Button("Installieren und neu starten") { updates.installAndRelaunch() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(updates.isBusy)
                } else {
                    Button("Herunterladen") { Task { await updates.download() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(updates.isBusy)
                }
            }
        }
    }
}
