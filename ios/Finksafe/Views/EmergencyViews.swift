import SwiftUI

/// Top section of the tab „Freigaben“ (Recto: `design/recto/pages/notaus-iphone.html`): the red button „Not-Aus“ with
/// its confirmation, or, while the Not-Aus is active, the card „Not-Aus aktiv“ with „Aufheben“ (Face ID, no dialog).
struct EmergencySection: View {
    @Environment(AppModel.self) private var model
    @State private var confirm = false

    var body: some View {
        if let state = model.emergency, state.active {
            Section {
                EmergencyCard(state: state, lifting: model.isBusy("notaus_lift")) {
                    Task { await model.liftEmergency() }
                }
            } footer: {
                Text(EmergencyText.activeFooter)
            }
        } else {
            Section {
                EmergencyButton(busy: model.isBusy("notaus")) { confirm = true }
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                    .confirmationDialog(EmergencyText.confirmTitle, isPresented: $confirm, titleVisibility: .visible) {
                        Button("Not-Aus auslösen", role: .destructive) { Task { await model.triggerEmergency() } }
                        Button("Abbrechen", role: .cancel) {}
                    } message: {
                        Text(EmergencyText.confirmMessage)
                    }
            } footer: {
                Text(EmergencyText.hint)
            }
        }
    }
}

/// Full-width red button; greyed out without a pairing.
struct EmergencyButton: View {
    var enabled = true
    var busy = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                if busy {
                    ProgressView().tint(.white)
                } else {
                    Image(systemName: "exclamationmark.octagon.fill")
                        .font(.title2)
                }
                Text("Not-Aus")
            }
            .font(.title3.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: 56)
            .foregroundStyle(enabled ? Color.white : Color(.tertiaryLabel))
            .background(enabled ? Color.red : Color(.tertiarySystemFill),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(!enabled || busy)
        .accessibilityIdentifier("notaus")
    }
}

/// „Not-Aus aktiv“: red head with time and device, the instances with their state, „Aufheben“ on neutral ground.
struct EmergencyCard: View {
    let state: EmergencyState
    var lifting = false
    let lift: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.octagon.fill")
                .font(.system(size: 30))
            VStack(alignment: .leading, spacing: 1) {
                Text("Not-Aus aktiv")
                    .font(.title3.bold())
                Text(state.subtitle)
                    .font(.footnote)
                    .opacity(0.92)
            }
            Spacer(minLength: 0)
        }
        .foregroundStyle(.white)
        .padding(.vertical, 12)
        .listRowBackground(Color.red)

        if !state.instances.isEmpty {
            Text("Instanzen")
                .font(.caption)
                .textCase(.uppercase)
                .foregroundStyle(.secondary)
                .listRowSeparator(.hidden, edges: .bottom)
            ForEach(state.instances) { InstanceRow(instance: $0) }
        }

        Button(action: lift) {
            HStack {
                Spacer()
                if lifting { ProgressView() } else { Text("Aufheben").fontWeight(.semibold) }
                Spacer()
            }
        }
        .disabled(lifting)
        .accessibilityIdentifier("notaus-aufheben")
    }
}

private struct InstanceRow: View {
    let instance: EmergencyState.Instance

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: instance.platform == "macos" ? "laptopcomputer" : "server.rack")
                .font(.system(size: 18))
                .foregroundStyle(.secondary)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 1) {
                Text(instance.name)
                if !instance.detail.isEmpty {
                    Text(instance.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 8)
            Label(instance.stateText, systemImage: instance.confirmed ? "checkmark.circle.fill" : "clock.fill")
                .font(.footnote)
                .foregroundStyle(instance.confirmed ? Color.green : Color.orange)
                .labelStyle(.titleAndIcon)
                .lineLimit(1)
        }
        .accessibilityElement(children: .combine)
    }
}
