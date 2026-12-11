import AVFoundation
import SwiftUI
import VisionKit

/// Camera sheet that closes as soon as it sees a Finksafe pairing QR code.
struct ScannerSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var camera = AVCaptureDevice.authorizationStatus(for: .video)

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("QR-Code scannen")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Abbrechen") { dismiss() }
                    }
                }
        }
        .task {
            if camera == .notDetermined {
                _ = await AVCaptureDevice.requestAccess(for: .video)
                camera = AVCaptureDevice.authorizationStatus(for: .video)
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        if !DataScannerViewController.isSupported {
            ContentUnavailableView("Scannen nicht möglich", systemImage: "qrcode.viewfinder",
                                   description: Text("Dieses Gerät kann keine QR-Codes scannen. Kopiere den Link am Mac und füge ihn ein."))
        } else if camera == .notDetermined {
            ProgressView()
        } else if camera != .authorized || !DataScannerViewController.isAvailable {
            ContentUnavailableView {
                Label("Kein Kamerazugriff", systemImage: "camera.fill")
            } description: {
                Text("Erlaube Finksafe die Kamera in den Einstellungen oder füge den Link ein.")
            } actions: {
                Button("Einstellungen öffnen") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                }
            }
        } else {
            QRScanner { text in
                guard model.handle(text: text) else { return false }
                dismiss()
                return true
            }
            .ignoresSafeArea(edges: .bottom)
            .overlay(alignment: .bottom) {
                Text("Richte die Kamera auf den QR-Code im Kopplungsfenster am Mac.")
                    .font(.subheadline.weight(.medium))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.regularMaterial, in: Capsule())
                    .padding(24)
            }
        }
    }
}

private struct QRScanner: UIViewControllerRepresentable {
    /// Returns true when the code was accepted; scanning stops then.
    let onCode: (String) -> Bool

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                                qualityLevel: .balanced, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        if !scanner.isScanning, !context.coordinator.done { try? scanner.startScanning() }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    func makeCoordinator() -> Coordinator { Coordinator(onCode: onCode) }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let onCode: (String) -> Bool
        var done = false

        init(onCode: @escaping (String) -> Bool) { self.onCode = onCode }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            for item in addedItems where !done {
                guard case .barcode(let code) = item, let text = code.payloadStringValue else { continue }
                if onCode(text) {
                    done = true
                    dataScanner.stopScanning()
                }
            }
        }
    }
}
