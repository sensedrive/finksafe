import Foundation
import LocalAuthentication
import Observation
import UIKit
import UserNotifications

@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()

    struct Message: Identifiable {
        let id = UUID()
        let title: String
        let text: String
    }

    /// A request opened from a notification; `approve` starts Face ID right away.
    struct RequestFocus: Identifiable, Equatable {
        let id: String
        var approve: Bool
    }

    private(set) var pairing: Pairing?
    private(set) var status: DeviceStatus?
    /// When `status` arrived; its relative times count from here.
    private(set) var statusDate = Date()
    private(set) var connectionError: String?
    /// The Mac no longer knows this iPhone.
    private(set) var deviceUnknown = false
    private(set) var busy: Set<String> = []
    private(set) var notificationStatus: UNAuthorizationStatus = .notDetermined
    private(set) var toast: String?
    var message: Message?
    var focus: RequestFocus?
    /// Link waiting for confirmation on the pairing screen.
    var pairLink: PairLink?
    /// Link received while already paired; replacing needs a confirmation.
    var replaceLink: PairLink?
    /// Unpairing at the Mac failed; offer to forget the pairing on this iPhone only.
    var offerLocalUnpair = false
    let isDemo: Bool

    @ObservationIgnored private var backend: (any Backend)?
    @ObservationIgnored private var pushToken: String?
    @ObservationIgnored private var refreshing = false
    @ObservationIgnored private var refreshQueued = false
    @ObservationIgnored private var toastTask: Task<Void, Never>?

    private init() {
        #if DEBUG
        if UserDefaults.standard.bool(forKey: "demo") {
            isDemo = true
            pairing = DemoBackend.pairing
            backend = DemoBackend()
            return
        }
        #endif
        isDemo = false
        if let saved = Pairing.load() {
            if DeviceKeys.exist {
                pairing = saved
                backend = RemoteBackend(pairing: saved)
            } else {
                // Restored from a backup onto another iPhone: the keys stay on the old one.
                Pairing.clear()
            }
        }
    }

    func isBusy(_ key: String) -> Bool { busy.contains(key) }

    func deadline(_ seconds: Double) -> Date { statusDate.addingTimeInterval(seconds) }

    // MARK: pairing

    func handle(url: URL) {
        guard let link = PairLink(url: url) else {
            message = Message(title: "Unbekannter Link", text: "Dieser Link ist kein Finksafe-Kopplungslink.")
            return
        }
        accept(link)
    }

    /// Text from the clipboard or a QR code. Returns whether it was a pairing link.
    @discardableResult
    func handle(text: String) -> Bool {
        guard let link = PairLink(string: text) else { return false }
        accept(link)
        return true
    }

    private func accept(_ link: PairLink) {
        if pairing != nil {
            replaceLink = link
        } else {
            pairLink = link
        }
    }

    func pair(_ link: PairLink, name rawName: String) async {
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...40).contains(name.count) else {
            message = Message(title: "Name ungültig", text: "Der Name muss 1 bis 40 Zeichen lang sein.")
            return
        }
        guard begin("pair") else { return }
        defer { end("pair") }
        do {
            let keys = try DeviceKeys.create()
            let signed = Data((APIClient.pairPrefix + link.token + "\n" + keys.device + "\n" + keys.approval).utf8)
            let deviceSignature = try DeviceKeys.sign(signed, role: .device)
            let context = try await DeviceKeys.authenticate(reason: "Freigabe-Schlüssel dieses iPhones bestätigen")
            let approvalSignature = try DeviceKeys.sign(signed, role: .approval, context: context)
            let token = pushToken
            let reply = try await APIClient(origin: link.origin).pair(
                token: link.token, name: name, deviceKey: keys.device, approvalKey: keys.approval, apnsToken: token,
                deviceSignature: deviceSignature, approvalSignature: approvalSignature)
            let pairing = Pairing(origin: link.origin, deviceID: reply.device, name: name, mac: reply.mac, apnsToken: token)
            pairing.save()
            self.pairing = pairing
            backend = RemoteBackend(pairing: pairing)
            pairLink = nil
            showToast("Gekoppelt mit „\(reply.mac)“")
            await refresh()
            await requestNotifications()
        } catch {
            DeviceKeys.delete()
            report(error, title: "Koppeln fehlgeschlagen")
        }
    }

    /// Forgets the current pairing (best effort at the Mac) and continues with the new link.
    func replacePairing() async {
        guard let link = replaceLink else { return }
        replaceLink = nil
        if let backend { try? await backend.unpair() }
        forget()
        pairLink = link
    }

    func unpair() async {
        guard let backend, begin("unpair") else { return }
        defer { end("unpair") }
        do {
            try await backend.unpair()
        } catch APIError.server("unknown_device") {
            // Already gone at the Mac.
        } catch {
            guard let text = Self.describe(error) else { return }
            message = Message(title: "Entkoppeln fehlgeschlagen", text: text)
            offerLocalUnpair = true
            return
        }
        forget()
    }

    /// Removes keys and pairing from this iPhone only.
    func forget() {
        if !isDemo {
            DeviceKeys.delete()
            Pairing.clear()
        }
        pairing = nil
        backend = nil
        status = nil
        connectionError = nil
        deviceUnknown = false
        focus = nil
        offerLocalUnpair = false
    }

    // MARK: status

    func refresh() async {
        guard backend != nil else { return }
        if refreshing {
            refreshQueued = true
            return
        }
        refreshing = true
        defer { refreshing = false }
        repeat {
            refreshQueued = false
            await loadStatus()
        } while refreshQueued
    }

    private func loadStatus() async {
        guard let backend else { return }
        do {
            let status = try await backend.status()
            self.status = status
            statusDate = .now
            connectionError = nil
            deviceUnknown = false
            if var pairing, !isDemo, pairing.mac != status.mac || pairing.name != status.device.name {
                pairing.mac = status.mac
                pairing.name = status.device.name
                pairing.save()
                self.pairing = pairing
            }
        } catch is CancellationError {
        } catch APIError.server("unknown_device") {
            deviceUnknown = true
            connectionError = "Dieses iPhone ist am Mac nicht mehr gekoppelt."
        } catch {
            connectionError = Self.describe(error)
        }
    }

    // MARK: actions

    /// Busy key of an approval; command requests approved with „merken“ have their own (spinner on that button).
    static func approveKey(_ requestID: String, remember: Bool = false) -> String {
        (remember ? "remember:" : "approve:") + requestID
    }

    /// Approves with Face ID. For command requests `remember` keeps the command for the entry („Ausführen und merken“).
    @discardableResult
    func approve(_ request: DeviceStatus.Request, remember: Bool = false) async -> Bool {
        let key = Self.approveKey(request.id, remember: remember)
        guard let backend, !isBusy(Self.approveKey(request.id, remember: !remember)), begin(key) else { return false }
        defer { end(key) }
        do {
            switch request.kind {
            case .access:
                let minutes = try await backend.approve(request: request.id, remember: nil,
                                                        reason: "\(request.agent.name) für \(request.minutes) Min. freigeben")
                showToast("Freigegeben für \(minutes) Minuten")
            case .command:
                let entry = request.command?.entryName ?? request.entries.first?.name ?? "den Eintrag"
                let reason = remember ? "Befehl für „\(entry)“ ausführen und merken" : "Befehl für „\(entry)“ einmal ausführen"
                _ = try await backend.approve(request: request.id, remember: remember, reason: reason)
                showToast(remember ? "Befehl freigegeben und gemerkt" : "Befehl einmal freigegeben")
            }
            status?.pending.removeAll { $0.id == request.id }
            await refresh()
            return true
        } catch {
            report(error, title: "Freigabe fehlgeschlagen")
            await refresh()
            return false
        }
    }

    /// Returns an error text, nil on success or cancellation.
    @discardableResult
    func deny(_ requestID: String, alert: Bool = true) async -> String? {
        guard let backend else { return "Dieses iPhone ist nicht gekoppelt." }
        guard begin("deny:" + requestID) else { return nil }
        defer { end("deny:" + requestID) }
        do {
            try await backend.deny(request: requestID)
            status?.pending.removeAll { $0.id == requestID }
            showToast("Abgelehnt")
            await refresh()
            return nil
        } catch {
            if alert { report(error, title: "Ablehnen fehlgeschlagen") }
            await refresh()
            return Self.describe(error)
        }
    }

    func lock() async {
        guard let backend, begin("lock") else { return }
        defer { end("lock") }
        do {
            try await backend.lock()
            showToast("Alles gesperrt")
            await refresh()
        } catch {
            report(error, title: "Sperren fehlgeschlagen")
        }
    }

    @discardableResult
    func grant(entries: [String], minutes: Int) async -> Bool {
        guard let backend, !entries.isEmpty, begin("grant") else { return false }
        defer { end("grant") }
        let reason = entries.count == 1 ? "1 Eintrag für \(minutes) Min. freigeben" : "\(entries.count) Einträge für \(minutes) Min. freigeben"
        do {
            try await backend.grant(entries: entries, minutes: minutes, reason: reason)
            showToast("Freigegeben für \(minutes) Minuten")
            await refresh()
            return true
        } catch {
            report(error, title: "Freigabe fehlgeschlagen")
            return false
        }
    }

    // MARK: notifications

    /// At launch: pick up the permission state and a fresh token.
    func startPush() async {
        await refreshNotificationStatus()
        registerIfAllowed()
    }

    func refreshNotificationStatus() async {
        notificationStatus = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    func requestNotifications() async {
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        await startPush()
    }

    private func registerIfAllowed() {
        switch notificationStatus {
        case .authorized, .provisional, .ephemeral: UIApplication.shared.registerForRemoteNotifications()
        default: break
        }
    }

    func setPushToken(_ token: String) {
        pushToken = token
        Task { await sendPushToken() }
    }

    /// Tells the Mac about a new token; retried at the next launch if it fails.
    private func sendPushToken() async {
        guard var pairing, let backend, let pushToken, pairing.apnsToken != pushToken, !isDemo else { return }
        do {
            try await backend.updateToken(pushToken)
            pairing.apnsToken = pushToken
            pairing.save()
            if self.pairing?.deviceID == pairing.deviceID { self.pairing = pairing }
        } catch {}
    }

    var pushActive: Bool { pairing?.apnsToken != nil }

    func handleNotification(action: String, requestID: String?) async {
        guard pairing != nil, let requestID else { return }
        switch action {
        case Push.denyAction:
            // Runs in the background: no alert, a notification if it fails.
            if let problem = await deny(requestID, alert: false) {
                await Push.notifyFailure(title: "Ablehnen fehlgeschlagen", text: problem)
            }
        case Push.approveAction:
            focus = RequestFocus(id: requestID, approve: true)
            await refresh()
        case UNNotificationDefaultActionIdentifier:
            focus = RequestFocus(id: requestID, approve: false)
            await refresh()
        default:
            break
        }
    }

    // MARK: helpers

    func showToast(_ text: String) {
        toast = text
        toastTask?.cancel()
        toastTask = Task {
            try? await Task.sleep(for: .seconds(2.5))
            if !Task.isCancelled { toast = nil }
        }
    }

    private func begin(_ key: String) -> Bool { busy.insert(key).inserted }

    private func end(_ key: String) { busy.remove(key) }

    private func report(_ error: Error, title: String) {
        guard let text = Self.describe(error) else { return }
        message = Message(title: title, text: text)
    }

    /// German text for an error; nil when the user cancelled.
    static func describe(_ error: Error) -> String? {
        switch error {
        case is CancellationError:
            return nil
        case let error as LAError:
            switch error.code {
            case .userCancel, .appCancel, .systemCancel: return nil
            case .biometryNotEnrolled: return "Face ID ist nicht eingerichtet. Richte Face ID in den Einstellungen ein."
            case .biometryNotAvailable: return "Face ID ist nicht verfügbar. Erlaube Finksafe Face ID in den Einstellungen."
            case .biometryLockout: return "Face ID ist gesperrt. Entsperre das iPhone mit deinem Code und versuche es erneut."
            case .authenticationFailed: return "Face ID hat dich nicht erkannt."
            default: return "Face ID ist fehlgeschlagen."
            }
        case let error as DeviceKeyError:
            switch error {
            case .missing: return "Die Schlüssel dieses iPhones fehlen. Entkopple das iPhone und kopple es neu."
            case .noBiometry: return "Face ID ist nicht eingerichtet. Richte Face ID in den Einstellungen ein, bevor du koppelst."
            case .keychain(let status): return "Der Schlüsselbund meldet Fehler \(status)."
            case .creation: return "Die Schlüssel konnten nicht erzeugt werden."
            }
        case let error as APIError:
            switch error {
            case .server(let code): return serverText(code)
            case .http(let code): return "Der Mac antwortet mit HTTP \(code)."
            case .unreachable: return "Der Mac ist nicht erreichbar. Ist er wach und mit Tailscale verbunden?"
            case .malformed: return "Der Mac hat unerwartet geantwortet. Ist Finksafe auf dem Mac aktuell?"
            }
        default:
            return "Signieren fehlgeschlagen. Ist Face ID seit dem Koppeln geändert worden, kopple das iPhone neu."
        }
    }

    static func serverText(_ code: String) -> String {
        switch code {
        case "not_found": return "Der Kopplungscode ist ungültig oder abgelaufen. Erzeuge am Mac einen neuen."
        case "bad_signature": return "Der Mac hat die Signatur abgelehnt."
        case "wrong_key": return "Diese Aktion braucht Face ID."
        case "wrong_challenge": return "Die Anfrage war veraltet. Bitte versuche es noch einmal."
        case "unknown_device": return "Dieses iPhone ist am Mac nicht mehr gekoppelt."
        case "not_pending": return "Die Anfrage ist nicht mehr offen: schon beantwortet oder abgelaufen."
        case "unknown_entry": return "Ein Eintrag existiert auf dem Mac nicht mehr."
        case "invalid_request": return "Der Mac hat die Anfrage nicht verstanden."
        case "not_configured": return "Die Fernfreigabe ist auf dem Mac nicht eingerichtet."
        case "locked", "vault_locked": return "Der Tresor auf dem Mac ist gesperrt."
        default: return "Der Mac meldet „\(code)“."
        }
    }
}
