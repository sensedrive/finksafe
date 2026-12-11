// Vault sync over a shared folder (docs/adr/0003): periodic and after every vault change. File IO runs on its own
// queue; the control channel never waits for a sync folder that is slow (iCloud placeholders, network mounts).
import FinksafeCore
import Foundation

let syncEngine = SyncEngine(vault: vault)
let syncQueue = DispatchQueue(label: "broker.sync")
#if os(Linux)
let syncPlatform = "linux"
#else
let syncPlatform = "macos"
#endif

/// Control ops that may change synced data; a sync runs after each successful one.
let syncTriggeringOps: Set<String> = [
    "save_entry", "delete_entry", "passkey_create", "passkey_delete", "create_agent_key", "revoke_agent_key",
    "remote_save", "remote_apns_save", "remote_apns_clear", "remote_device_delete", "remote_device_rename", "remote_disable",
    "command_forget",
]

/// One sync run; logs counts only. Safe to call from any thread.
@discardableResult
func runSync(_ reason: String) -> SyncReport? {
    guard syncEngine.status().configured else { return nil }
    do {
        let report = try syncEngine.sync(origin: vault.snapshot().remote?.origin)
        if let change = report.emergency { adoptEmergency(change) }
        if report.applied > 0 {
            engine.invalidateAll()
            lastActivity.record("Synchronisiert: \(report.applied) Änderungen übernommen")
            logLine("finksafe-broker", "sync (\(reason)): \(report.applied) applied\(report.written ? ", written" : "")")
        }
        for name in report.overwritten {
            audit.append(actor: .object(["kind": .string("app"), "name": .string("Synchronisation")]), action: "sync_overwritten",
                         entry: nil, detail: name, result: "overwritten", durationMs: nil)
        }
        return report
    } catch {
        logLine("finksafe-broker", "sync (\(reason)) failed: \((error as? SyncError)?.code ?? "error")")
        return nil
    }
}

func scheduleSync(_ reason: String) {
    syncQueue.async { runSync(reason) }
}

let syncTimer = DispatchSource.makeTimerSource(queue: syncQueue)

/// Called once from main.swift (top-level statements are only allowed there).
func startSyncTimer() {
    syncTimer.schedule(deadline: .now() + 2, repeating: .seconds(15))
    syncTimer.setEventHandler { runSync("timer") }
    syncTimer.resume()
}

func syncStatusJSON() -> JSON {
    let status = syncEngine.status()
    guard status.configured else { return .null }
    func member(_ item: SyncStatus.Member) -> JSON {
        .object([
            "id": .string(item.id), "name": .string(item.name), "platform": .string(item.platform),
            "fingerprint": .string(item.fingerprint), "self": .bool(item.isSelf), "revoked": .bool(item.revoked),
            "last_seen": item.lastSeen.map { .string(iso.string(from: $0)) } ?? .null,
        ])
    }
    return .object([
        "folder": status.folder.map { .string($0) } ?? .null, "device_id": status.deviceID.map { .string($0) } ?? .null,
        "device_name": status.deviceName.map { .string($0) } ?? .null, "joined": .bool(status.joined),
        "fingerprint": status.fingerprint.map { .string($0) } ?? .null,
        "members": .array(status.members.filter { !$0.revoked }.map(member)),
        "pending": .array(status.pending.map(member)),
        "last_sync": status.lastSync.map { .string(iso.string(from: $0)) } ?? .null,
        "last_error": status.lastError.map { .string($0) } ?? .null,
    ])
}

/// Sync control ops; nil = not a sync op. File IO is synchronous here: these are rare, user-initiated actions.
func handleSync(_ op: String, _ request: JSON) -> JSON? {
    func text(_ key: String) -> String? { if case .string(let value)? = request[key] { value } else { nil } }
    func folder() -> URL? {
        guard let path = text("folder")?.trimmingCharacters(in: .whitespaces), !path.isEmpty else { return nil }
        return URL(fileURLWithPath: (path as NSString).expandingTildeInPath, isDirectory: true).standardizedFileURL
    }
    func name() -> String { cleanLabel(text("name") ?? "").isEmpty ? (Host.current().localizedName ?? "Rechner") : cleanLabel(text("name") ?? "") }
    func attempt(_ body: () throws -> Void, adding extra: [String: JSON] = [:]) -> JSON {
        do {
            try body()
            runSync(op)
            return status(adding: extra)
        } catch let problem as SyncError {
            return failure(problem.code)
        } catch let problem as VaultFailure {
            return failure(problem.code)
        } catch {
            return failure("io_failed")
        }
    }
    switch op {
    case "sync_status":
        return status()
    case "sync_now":
        guard syncEngine.status().configured else { return failure("not_configured") }
        runSync("manual")
        return status()
    case "sync_create":
        guard let folder = folder() else { return failure("folder_missing") }
        return attempt { try syncEngine.create(folder: folder, deviceName: name(), platform: syncPlatform, origin: vault.snapshot().remote?.origin) }
    case "sync_join":
        guard let folder = folder() else { return failure("folder_missing") }
        var fingerprint = ""
        let reply = attempt { fingerprint = try syncEngine.requestJoin(folder: folder, deviceName: name(), platform: syncPlatform) }
        guard case .object(var object) = reply, reply["ok"] != .bool(false) else { return reply }
        object["fingerprint"] = .string(fingerprint)
        return .object(object)
    case "sync_approve":
        guard let member = text("member") else { return failure("bad_request") }
        return attempt { try syncEngine.approve(memberID: member) }
    case "sync_remove":
        guard let member = text("member") else { return failure("bad_request") }
        return attempt { try syncEngine.remove(memberID: member) }
    case "sync_leave":
        return attempt { try syncEngine.leave() }
    default:
        return nil
    }
}
