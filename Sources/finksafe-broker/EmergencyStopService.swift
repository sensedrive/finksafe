// Not-Aus (ADR 0009): triggered or lifted by a human (control channel: Mac app, finksafe-cli on Linux), taken over from
// the sync, enforced by one check „Not-Aus aktiv?“ on every way that opens access. The state lives in the vault, so it
// survives a restart; `SyncEngine` spreads it as the record `notaus/verbund` and writes the acknowledgements.
import FinksafeCore
import Foundation

let emergencyActor: JSON = .object(["kind": .string("app"), "name": .string("Not-Aus")])

func emergencyReply() -> JSON {
    .object(["status": .string(DenyReason.emergencyStop.rawValue), "message": .string(EmergencyStop.message)])
}

/// The check for the request channel: while the Not-Aus is active the call is refused and recorded with the result
/// `emergency_stop`; nil = go on.
func refuseDuringEmergency(_ detail: String? = nil, entry: VaultEntry? = nil, record: (VaultEntry?, String?, String) -> Void) -> JSON? {
    guard vault.emergencyActive else { return nil }
    record(entry, detail, DenyReason.emergencyStop.rawValue)
    return emergencyReply()
}

/// Everything `lock` ends (grants, cached sessions, running requests), plus every open request: denied, every running
/// command: killed with its process group, every open or once-approved command: dropped.
func emergencyLockdown() {
    grants.lock(reason: .emergencyStop)
    engine.invalidateAll()
    let stopped = runningCommands.stopAll()
    let dropped = commandPlans.discardAll()
    if stopped + dropped > 0 { logLine("finksafe-broker", "emergency stop: \(stopped) running commands stopped, \(dropped) planned dropped") }
    for request in desk.pending() { denyForEmergency(request.id) }
}

/// Denies one open request because of the Not-Aus (logged and audited); not open anymore: nothing happens.
func denyForEmergency(_ id: String) {
    guard let resolved = desk.resolve(id, as: .denied) else { return }
    logLine("finksafe-broker", "\(resolved.isCommand ? "command" : "access") request \(resolved.id.prefix(6))… denied (Not-Aus)")
    audit.append(actor: emergencyActor, action: "deny_request", entry: nil, detail: "\(agentName(resolved)): \(requestSummary(resolved))",
                 result: DenyReason.emergencyStop.rawValue, durationMs: nil)
}

private func localDeviceName() -> String { Host.current().localizedName ?? ProcessInfo.processInfo.hostName }

/// Triggers (`active`) or lifts the Not-Aus as the human behind `actor`. Already in that state: nothing changes.
/// `via`: `iphone` for the paired iPhone; else derived from the actor (Mac app or finksafe-cli).
func setEmergency(active: Bool, actor: JSON, via explicitVia: String? = nil, started: Date = Date()) -> JSON {
    let via = explicitVia ?? (actor == appActor ? "app" : (actor["kind"] == .string("cli") ? "cli" : ""))
    let result: (state: EmergencyStop, changed: Bool)
    do {
        result = try vault.setEmergency(active: active, via: via, deviceName: localDeviceName())
    } catch let problem as VaultFailure {
        return failure(problem.code)
    } catch let problem as EmergencyError {
        return failure(problem.code)
    } catch {
        return failure("keychain_failed")
    }
    guard result.changed else { return status() }
    let state = result.state
    if active {
        emergencyLockdown()
        lastActivity.record("Not-Aus ausgelöst")
        logLine("finksafe-broker", "emergency stop triggered (\(via))")
    } else {
        // Lifting opens nothing: locked as after a restart.
        grants.lock()
        lastActivity.record("Not-Aus aufgehoben")
        logLine("finksafe-broker", "emergency stop lifted (\(via))")
    }
    audit.append(actor: actor, action: active ? "notaus" : "notaus_lift", entry: nil,
                 detail: "\(active ? "ausgelöst" : "aufgehoben") laut \(state.deviceName) über \(state.viaLabel)",
                 result: active ? "triggered" : "lifted", durationMs: milliseconds(since: started))
    spreadEmergency(active ? "notaus" : "notaus_lift")
    return status()
}

/// A state from another device arrived with the sync or on the direct way (already stored in the vault).
func adoptEmergency(_ change: EmergencyChange, from source: String = "sync") {
    let state = change.adopted
    let when = iso.string(from: state.time)
    if state.active {
        emergencyLockdown()
        lastActivity.record("Not-Aus übernommen")
        logLine("finksafe-broker", "emergency stop taken over (\(source))")
        audit.append(actor: emergencyActor, action: "notaus", entry: nil, detail: "übernommen, ausgelöst laut \(state.deviceName) um \(when)",
                     result: "adopted", durationMs: nil)
    } else if change.previous?.active == true {
        grants.lock()
        lastActivity.record("Not-Aus aufgehoben (übernommen)")
        logLine("finksafe-broker", "emergency stop lift taken over (\(source))")
        audit.append(actor: emergencyActor, action: "notaus_lift", entry: nil,
                     detail: "übernommen, aufgehoben laut \(state.deviceName) um \(when)", result: "adopted", durationMs: nil)
    }
}

/// `notaus` in the status: the state and, within a Verbund, every instance with its acknowledgement.
func emergencyJSON() -> JSON {
    let data = vault.snapshot()
    let stop = data.notaus
    let instances = syncEngine.status().emergencyInstances(stop: stop, state: data.sync, direct: directAcks.all()).map { item -> JSON in
        .object([
            "id": .string(item.id), "name": .string(item.name), "platform": .string(item.platform), "self": .bool(item.isSelf),
            "confirmed": .bool(item.confirmed), "confirmed_at": item.confirmedAt.map { .string(iso.string(from: $0)) } ?? .null,
            "last_seen": item.lastSeen.map { .string(iso.string(from: $0)) } ?? .null,
            "origin": item.origin.map { .string($0) } ?? .null,
        ])
    }
    return .object([
        "active": .bool(stop?.active == true),
        "time": stop.map { .string(iso.string(from: $0.time)) } ?? .null,
        "device_id": stop.map { .string($0.deviceID) } ?? .null,
        "device_name": stop.map { .string($0.deviceName) } ?? .null,
        "via": stop.map { .string($0.via) } ?? .null,
        "version": data.sync?.emergencyVersion.map { .number(Double($0)) } ?? .null,
        "instances": .array(instances),
    ])
}

/// Control ops of the Not-Aus; nil = not one of them. Never on the request channel (agents).
func handleEmergency(_ op: String, actor: JSON) -> JSON? {
    switch op {
    case "notaus_trigger": setEmergency(active: true, actor: actor)
    case "notaus_lift": setEmergency(active: false, actor: actor)
    default: nil
    }
}

// MARK: direct way (ADR 0010)

/// Acknowledgements that came back on the direct way, until the sync folder has them too (per process).
final class DirectAcks: @unchecked Sendable {
    private let mutex = NSLock()
    private var acks: [String: EmergencyAck] = [:]

    func record(_ deviceID: String, version: UInt64) {
        mutex.withLock {
            if (acks[deviceID]?.version ?? 0) < version { acks[deviceID] = EmergencyAck(version: version, time: Date()) }
        }
    }

    func all() -> [String: EmergencyAck] { mutex.withLock { acks } }
}

let directAcks = DirectAcks()
let directTimeout: TimeInterval = 5
private let directTransport = HardenedHTTP(timeout: directTimeout)

/// e2e/smoke only (test profile): `<origin>=<base>[,…]` sends to `<base>` instead of the origin in the device document,
/// for instances on one machine without `tailscale serve`.
private let directEndpoints: [String: String] = {
    guard profile.allowsVaultDeletion, let text = option("--notaus-endpoints") else { return [:] }
    return Dictionary(text.split(separator: ",").compactMap { pair -> (String, String)? in
        let parts = pair.split(separator: "=", maxSplits: 1).map(String.init)
        return parts.count == 2 ? (parts[0], parts[1]) : nil
    }, uniquingKeysWith: { first, _ in first })
}()

/// After a change by a human on this instance: the state goes at once to every other instance with a known approval
/// page (`POST <origin>/api/notaus`), all at the same time, at most 5 seconds each, no retry; then a sync run. States
/// that arrived over the direct way or the sync are never passed on.
func spreadEmergency(_ reason: String) {
    let data = vault.snapshot()
    let targets = syncEngine.status().emergencyInstances(stop: data.notaus, state: data.sync)
        .filter { !$0.isSelf && $0.origin != nil }
    guard !targets.isEmpty, let message = syncEngine.emergencyMessage() else {
        scheduleSync(reason)
        return
    }
    Task.detached {
        let body = message.data()
        let reached = await withTaskGroup(of: Bool.self) { group -> Int in
            for target in targets {
                group.addTask { await sendEmergency(body, to: target) }
            }
            var count = 0
            for await ok in group where ok { count += 1 }
            return count
        }
        logLine("finksafe-broker", "emergency stop sent directly: \(reached) of \(targets.count) instances confirmed")
        scheduleSync(reason)
    }
}

private func sendEmergency(_ body: Data, to target: EmergencyInstance) async -> Bool {
    guard let origin = target.origin, let url = URL(string: (directEndpoints[origin] ?? origin) + "/api/notaus") else { return false }
    var request = URLRequest(url: url, timeoutInterval: directTimeout)
    request.httpMethod = "POST"
    request.httpBody = body
    request.setValue("application/json", forHTTPHeaderField: "content-type")
    guard let response = try? await directTransport.send(request), response.status == 200,
          let reply = JSON(data: response.body), reply["device"] == .string(target.id),
          case .number(let number)? = reply["version"], let version = UInt64(exactly: number) else { return false }
    directAcks.record(target.id, version: version)
    return true
}

/// `POST /api/notaus` on the approval page: a state from another instance of the Verbund. Not openable with a vault key
/// of the Verbund: 403 and nothing in the audit log (strangers must not fill it).
func receiveDirectEmergency(_ body: Data) -> PageResponse {
    guard let message = JSON(data: body), let receipt = syncEngine.receiveEmergency(message) else {
        return .error("forbidden", status: 403)
    }
    if let change = receipt.change { adoptEmergency(change, from: "direct") }
    // Taken over and acknowledged: the acknowledgement goes to the sync folder at once. A replayed older state does not.
    if receipt.tookOver { scheduleSync("notaus_direct") }
    return .json(["status": .string("ok"), "device": .string(receipt.deviceID), "version": .number(Double(receipt.version))])
}
