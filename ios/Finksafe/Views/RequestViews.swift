import SwiftUI

/// A pending agent request: who, why, which entries, how long; deny or approve with Face ID.
struct RequestCard: View {
    @Environment(AppModel.self) private var model
    let request: DeviceStatus.Request

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "sparkles")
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

            RequestActions(request: request)
        }
        .padding(.vertical, 6)
    }
}

private struct RequestActions: View {
    @Environment(AppModel.self) private var model
    let request: DeviceStatus.Request

    var body: some View {
        let busy = model.isBusy("approve:" + request.id) || model.isBusy("deny:" + request.id)
        // Side by side when the approve label fits, else stacked.
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                denyButton.frame(width: 120)
                approveButton
            }
            VStack(spacing: 10) {
                approveButton
                denyButton
            }
        }
        .controlSize(.large)
        .disabled(busy)
    }

    private var denyButton: some View {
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

    private var approveButton: some View {
        Button {
            Task { await model.approve(request) }
        } label: {
            HStack(spacing: 6) {
                if model.isBusy("approve:" + request.id) { ProgressView().tint(.white) } else { Image(systemName: "faceid") }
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

/// A request opened from a notification. With `focus.approve` Face ID starts right away.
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
            .navigationTitle("Freigabe angefragt")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Schließen") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .task(id: request?.id) {
            guard let request else {
                // Answered here (or elsewhere) after it was shown: nothing left to do.
                if seen { dismiss() }
                return
            }
            seen = true
            if focus.approve, !approvalStarted {
                approvalStarted = true
                await model.approve(request)
            }
        }
    }
}
