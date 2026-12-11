import AppKit
import SwiftUI
import Vision

/// New/edit sheet. Secrets typed here go straight into `save_entry`; existing secrets are never loaded.
struct EntryEditorView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let request: EditorRequest
    let onSaved: (String) -> Void

    @State private var pluginID = ""
    @State private var name = ""
    @State private var texts: [String: String] = [:]
    /// New secret/totp input; empty = unchanged.
    @State private var secrets: [String: String] = [:]
    /// Secret/totp keys the user explicitly removed (sent as null).
    @State private var cleared: Set<String> = []
    @State private var saving = false
    @State private var error: String?
    @State private var prepared = false

    private var existing: Entry? {
        if case .edit(let entry) = request { return entry }
        return nil
    }

    private var plugin: Plugin? { model.status.plugin(pluginID) }

    private var editableFields: [PluginField] { plugin?.fields.filter { $0.kind != .passkey } ?? [] }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    if existing == nil {
                        Picker("Plugin", selection: $pluginID) {
                            ForEach(sortedPlugins) { plugin in
                                Label(plugin.name, systemImage: plugin.symbol).tag(plugin.id)
                            }
                        }
                        .onChange(of: pluginID) { _, _ in resetFields() }
                    } else {
                        LabeledContent("Plugin", value: plugin?.name ?? pluginID)
                    }
                    if let description = plugin?.description, !description.isEmpty {
                        Text(description).font(.callout).foregroundStyle(.secondary)
                    }
                    TextField("Name", text: $name, prompt: Text("z. B. Kunden-CMS"))
                }
                if !editableFields.isEmpty {
                    Section("Felder") {
                        ForEach(editableFields) { field in
                            fieldEditor(field)
                        }
                    }
                }
            }
            .formStyle(.grouped)

            Divider()
            HStack {
                if let error {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .lineLimit(2)
                } else if !missing.isEmpty {
                    Text("Fehlt: \(missing.joined(separator: ", "))")
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                if saving { ProgressView().controlSize(.small) }
                Button("Abbrechen", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(existing == nil ? "Anlegen" : "Sichern") { Task { await save() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!missing.isEmpty || saving || plugin == nil || !model.brokerRunning || !model.status.vaultReadable)
            }
            .padding(16)
        }
        .frame(width: 540, height: 600)
        .onAppear(perform: prepare)
    }

    @ViewBuilder
    private func fieldEditor(_ field: PluginField) -> some View {
        let title = field.required ? "\(field.label) *" : field.label
        VStack(alignment: .leading, spacing: 4) {
            switch field.kind {
            case .text, .url:
                TextField(title, text: textBinding(field.key), prompt: Text(field.example ?? field.defaultValue ?? ""))
            case .secret where field.multiline:
                Text(title)
                PlainTextEditor(text: secretBinding(field.key))
                    .frame(height: 96)
                    .overlay(alignment: .topLeading) {
                        if (secrets[field.key] ?? "").isEmpty {
                            Text(secretPrompt(field).isEmpty ? "einfügen oder aus Datei laden" : secretPrompt(field))
                                .font(.callout)
                                .foregroundStyle(.tertiary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 4)
                                .allowsHitTesting(false)
                        }
                    }
                    .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(Color.secondary.opacity(0.3)))
                HStack {
                    Button("Aus Datei laden …") { importSecretFile(into: field.key, label: field.label) }
                        .controlSize(.small)
                    Spacer()
                }
                removeControl(field)
            case .secret:
                SecureField(title, text: secretBinding(field.key), prompt: Text(secretPrompt(field)))
                removeControl(field)
            case .totp:
                SecureField(title, text: secretBinding(field.key), prompt: Text(totpPrompt(field)))
                HStack {
                    Button("QR-Code aus Bild …") { importQRCode(into: field.key) }
                        .controlSize(.small)
                    Spacer()
                }
                removeControl(field)
            case .passkey:
                EmptyView()
            }
            if let help = field.help, !help.isEmpty {
                Text(help).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private func removeControl(_ field: PluginField) -> some View {
        if existing?.secrets[field.key] == true {
            HStack {
                if cleared.contains(field.key) {
                    Text("wird beim Sichern entfernt").font(.caption).foregroundStyle(.orange)
                    Button("Rückgängig") { cleared.remove(field.key) }.controlSize(.small)
                } else {
                    Button("Entfernen", role: .destructive) {
                        cleared.insert(field.key)
                        secrets[field.key] = ""
                    }
                    .controlSize(.small)
                }
                Spacer()
            }
        }
    }

    private func secretPrompt(_ field: PluginField) -> String {
        if cleared.contains(field.key) { return "wird entfernt" }
        return existing?.secrets[field.key] == true ? "unverändert" : ""
    }

    private func totpPrompt(_ field: PluginField) -> String {
        if cleared.contains(field.key) { return "wird entfernt" }
        return existing?.secrets[field.key] == true ? "unverändert" : "otpauth://… oder Base32-Schlüssel"
    }

    private func textBinding(_ key: String) -> Binding<String> {
        Binding(get: { texts[key] ?? "" }, set: { texts[key] = $0 })
    }

    private func secretBinding(_ key: String) -> Binding<String> {
        Binding(get: { secrets[key] ?? "" }, set: { value in
            secrets[key] = value
            if !value.isEmpty { cleared.remove(key) }
        })
    }

    private var sortedPlugins: [Plugin] {
        model.status.plugins.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    private var missing: [String] {
        var result: [String] = []
        if name.trimmingCharacters(in: .whitespaces).isEmpty { result.append("Name") }
        for field in editableFields where field.required {
            switch field.kind {
            case .text, .url:
                if (texts[field.key] ?? "").trimmingCharacters(in: .whitespaces).isEmpty { result.append(field.label) }
            case .secret, .totp:
                let typed = !(secrets[field.key] ?? "").isEmpty
                let kept = existing?.secrets[field.key] == true && !cleared.contains(field.key)
                if !typed && !kept { result.append(field.label) }
            case .passkey:
                break
            }
        }
        return result
    }

    private func prepare() {
        guard !prepared else { return }
        prepared = true
        if let existing {
            pluginID = existing.plugin
            name = existing.name
            texts = existing.values
        } else {
            pluginID = sortedPlugins.first?.id ?? ""
            resetFields()
        }
    }

    private func resetFields() {
        guard existing == nil else { return }
        texts = [:]
        secrets = [:]
        cleared = []
        error = nil
        for field in editableFields where field.kind == .text || field.kind == .url {
            if let value = field.defaultValue { texts[field.key] = value }
        }
    }

    private func save() async {
        guard let plugin else { return }
        var values: [String: Any] = [:]
        for field in editableFields {
            switch field.kind {
            case .text, .url:
                let value = (texts[field.key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                values[field.key] = value.isEmpty ? NSNull() : value
            case .secret, .totp:
                var value = secrets[field.key] ?? ""
                if field.kind == .totp { value = value.trimmingCharacters(in: .whitespacesAndNewlines) }
                if !value.isEmpty {
                    values[field.key] = value
                } else if cleared.contains(field.key) {
                    values[field.key] = NSNull()
                }
            case .passkey:
                break
            }
        }
        saving = true
        error = nil
        let result = await model.saveEntry(id: existing?.id, name: name.trimmingCharacters(in: .whitespaces),
                                           plugin: plugin.id, values: values)
        saving = false
        switch result {
        case .success(let id):
            secrets = [:]
            model.show(existing == nil ? "„\(name)“ angelegt." : "„\(name)“ gesichert.", .success)
            onSaved(id)
            dismiss()
        case .failure(let failure):
            error = failure.message
        }
    }

    private func importQRCode(into key: String) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        panel.message = "Bild mit dem QR-Code der Zwei-Faktor-Einrichtung wählen"
        panel.prompt = "Einlesen"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if let payload = decodeOTPAuthQRCode(url) {
            secrets[key] = payload
            cleared.remove(key)
            error = nil
        } else {
            error = "Im Bild wurde kein otpauth://-QR-Code gefunden."
        }
    }

    /// Reads a key or config file (≤ 64 KiB, UTF-8) into the multi-line secret; it is only kept until saved.
    private func importSecretFile(into key: String, label: String) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.message = "Datei für „\(label)“ wählen"
        panel.prompt = "Laden"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let data = try? Data(contentsOf: url), data.count <= 65_536, let text = String(data: data, encoding: .utf8) else {
            error = "„\(url.lastPathComponent)“ ist keine lesbare Textdatei (höchstens 64 KB)."
            return
        }
        secrets[key] = text
        cleared.remove(key)
        error = nil
    }
}

/// Monospaced multi-line text without smart quotes, dashes or other substitutions (keys and configs must stay exact).
struct PlainTextEditor: NSViewRepresentable {
    @Binding var text: String

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        guard let view = scroll.documentView as? NSTextView else { return scroll }
        view.isRichText = false
        view.allowsUndo = true
        view.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
        view.isAutomaticQuoteSubstitutionEnabled = false
        view.isAutomaticDashSubstitutionEnabled = false
        view.isAutomaticTextReplacementEnabled = false
        view.isAutomaticSpellingCorrectionEnabled = false
        view.isContinuousSpellCheckingEnabled = false
        view.isGrammarCheckingEnabled = false
        view.isAutomaticLinkDetectionEnabled = false
        view.isAutomaticDataDetectionEnabled = false
        view.textContainerInset = NSSize(width: 2, height: 4)
        view.drawsBackground = false
        view.delegate = context.coordinator
        view.string = text
        scroll.drawsBackground = false
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? NSTextView, view.string != text else { return }
        view.string = text
    }

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    final class Coordinator: NSObject, NSTextViewDelegate {
        let text: Binding<String>
        init(text: Binding<String>) { self.text = text }

        func textDidChange(_ notification: Notification) {
            guard let view = notification.object as? NSTextView else { return }
            text.wrappedValue = view.string
        }
    }
}

/// Returns the first QR payload starting with `otpauth://` in the image.
func decodeOTPAuthQRCode(_ url: URL) -> String? {
    guard let image = NSImage(contentsOf: url) else { return nil }
    var rect = CGRect(origin: .zero, size: image.size)
    guard let cgImage = image.cgImage(forProposedRect: &rect, context: nil, hints: nil) else { return nil }
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    do {
        try VNImageRequestHandler(cgImage: cgImage).perform([request])
    } catch {
        return nil
    }
    return (request.results ?? [])
        .compactMap(\.payloadStringValue)
        .first { $0.lowercased().hasPrefix("otpauth://") }
}
