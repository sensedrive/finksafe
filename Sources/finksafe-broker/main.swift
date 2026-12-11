// finksafe-broker: the only process that reads the vault (passwords, tokens, TOTP seeds, passkeys).
// Control channel: stdin/stdout from the launching app (macOS) or the admin socket for finksafe-cli (Linux, headless).
// Request channel: TCP 127.0.0.1 for the MCP server. Protocols: see README ("Protokolle").
import FinksafeCore
import Foundation
#if canImport(Network)
import Network
#endif

signal(SIGPIPE, SIG_IGN)
setvbuf(stdout, nil, _IOLBF, 0)
#if os(Linux)
prepareLinuxProcess()
#endif

func fail(_ message: String, code: Int32) -> Never {
    logLine("finksafe-broker", message)
    exit(code)
}

func option(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let index = args.firstIndex(of: name), index + 1 < args.count else { return nil }
    return args[index + 1]
}

let profile: BrokerProfile
switch option("--profile") ?? "production" {
case "production":
    profile = .production
case "e2e":
    guard let runID = option("--run-id"),
          let e2e = BrokerProfile.endToEnd(runID: runID, extraPlugins: option("--plugins-dir").map { URL(fileURLWithPath: $0, isDirectory: true) },
                                            extraToolbox: option("--toolbox-dir").map { URL(fileURLWithPath: $0, isDirectory: true) })
    else { fail("e2e profile needs --run-id [a-z0-9]{1,32}", code: 64) }
    profile = e2e
default:
    fail("unknown profile", code: 64)
}

#if os(macOS)
if profile.verifiesParent {
    guard ParentCheck.parentIsFinksafeApp() else { fail("refusing to start: not launched by the signed Finksafe app", code: 78) }
    guard ParentCheck.ownBundleIsIntact() else { fail("refusing to start: app bundle signature invalid (plugins modified?)", code: 78) }
}
#endif

let plugins: [String: Plugin]
do {
    plugins = try PluginLoader.load(directories: profile.pluginDirectories)
} catch {
    fail("plugin error: \(error)", code: 65)
}

let grants = GrantController(clock: SystemContinuousClock())
let vault = Vault(store: { () -> SecretStore in
    #if os(macOS)
    return KeychainStore(service: profile.vaultService, account: profile.vaultAccount)
    #else
    return linuxVaultStore()
    #endif
}())
let engine = PluginEngine(plugins: plugins, vault: vault, transport: HardenedHTTP(timeout: 30))
let lastActivity = LastActivity()
let maxRequestBytes = 8 * 1024 * 1024

let auditFile: URL = {
    #if os(macOS)
    return profile.allowsVaultDeletion
        ? URL(fileURLWithPath: option("--audit-file") ?? NSTemporaryDirectory() + "finksafe-\(profile.vaultAccount)-audit.jsonl")
        : FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/Finksafe/audit.jsonl")
    #else
    return stateDirectory.appendingPathComponent("audit.jsonl")
    #endif
}()
let audit = AuditLog(file: auditFile, key: { vault.auditKey() })
let appActor: JSON = .object(["kind": .string("app"), "name": .string("Finksafe-App")])

/// Who is calling, as far as the broker can tell. Only an agent key makes the name verified.
func agentActor(_ request: JSON) -> JSON {
    let info = request["agent"]
    func text(_ key: String, _ limit: Int) -> String? {
        guard case .string(let value)? = info?[key] else { return nil }
        let cleaned = String(value.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7f }.prefix(limit).map(Character.init))
        return cleaned.isEmpty ? nil : cleaned
    }
    let via = text("via", 20) == "sandbox" ? "sandbox" : "local"
    let client = text("client", 100)
    var name = text("name", 60)
    var verified = false
    let keyText = text("key", 200) ?? (request["agent_key"].flatMap { if case .string(let key) = $0 { key } else { nil } })
    if let keyText, let key = vault.verifyAgentKey(keyText) {
        name = key.name
        verified = true
    }
    var pid: JSON = .null
    var process: JSON = .null
    if via == "local", case .number(let number)? = info?["pid"], number > 1, number < 1e7 {
        pid = .number(number)
        #if os(macOS)
        var buffer = [CChar](repeating: 0, count: 4096)
        if proc_pidpath(pid_t(number), &buffer, UInt32(buffer.count)) > 0 {
            process = .string(URL(fileURLWithPath: String(cString: buffer)).lastPathComponent)
        }
        #else
        // Readable only for processes of the same user (agents run under other users: stays null).
        if let path = try? FileManager.default.destinationOfSymbolicLink(atPath: "/proc/\(Int(number))/exe") {
            process = .string(URL(fileURLWithPath: path).lastPathComponent)
        }
        #endif
    }
    return .object([
        "kind": .string("agent"), "name": .string(name ?? client?.components(separatedBy: " ").first ?? "unbekannter Agent"),
        "verified": .bool(verified), "client": client.map { .string($0) } ?? .null,
        "process": process, "pid": pid, "via": .string(via),
    ])
}

func milliseconds(since start: Date) -> Int { Int(Date().timeIntervalSince(start) * 1000) }

let ticker = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "broker.ticker"))
ticker.schedule(deadline: .now(), repeating: .milliseconds(200))
ticker.setEventHandler {
    grants.tick()
    expireRequests()
}
ticker.resume()

// MARK: request channel (MCP)

func statusReply(_ status: String) -> JSON { .object(["status": .string(status)]) }

func entryList() -> JSON {
    let entries = vault.snapshot().entries.map { entry -> JSON in
        let remaining: JSON = if case .granted(let seconds) = grants.access(entry.id) { .number(seconds.rounded(.up)) } else { .null }
        return .object([
            "id": .string(entry.id), "name": .string(entry.name), "plugin": .string(entry.plugin),
            "plugin_name": .string(plugins[entry.plugin]?.name ?? entry.plugin),
            "base": engine.base(of: entry).map { .string($0.absoluteString) } ?? .null,
            "allow": .array((plugins[entry.plugin]?.allow ?? []).map { .string($0) }),
            "granted": .bool(remaining != .null), "remaining": remaining,
        ])
    }
    var reply: [String: JSON] = ["status": .string("ok"), "entries": .array(entries)]
    // Agents keep seeing their entries during a Not-Aus, and why nothing opens.
    if vault.emergencyActive { reply["emergency_stop"] = .bool(true) }
    return .object(reply)
}

func answer(_ request: JSON) async -> JSON {
    guard case .string(let op)? = request["op"] else { return statusReply("invalid_request") }
    let started = Date()
    let actor = agentActor(request)
    func record(_ entry: VaultEntry?, _ detail: String?, _ result: String) {
        audit.append(actor: actor, action: op, entry: entry.map { ($0.id, $0.name) }, detail: detail, result: result, durationMs: milliseconds(since: started))
    }
    switch op {
    case "list_entries":
        let list = entryList()
        let count: Int = if case .array(let items)? = list["entries"] { items.count } else { 0 }
        lastActivity.record("list_entries")
        record(nil, "\(count) Einträge", "ok")
        return list

    case "check_login":
        guard case .string(let reference)? = request["entry"], let entry = vault.snapshot().entry(reference) else {
            record(nil, "unbekannter Eintrag", "invalid_request")
            return statusReply("invalid_request")
        }
        if let refused = refuseDuringEmergency(entry: entry, record: record) { return refused }
        let status: String
        switch await grants.run(entry: entry.id, { await engine.check(entry) }) {
        case .completed(let result):
            status = [.success, .invalidCredentials, .notSupported].contains(result) ? result.rawValue : "unavailable"
        case .denied(let reason):
            status = reason.rawValue
        }
        if status == DenyReason.emergencyStop.rawValue {
            record(entry, nil, status)
            return emergencyReply()
        }
        lastActivity.record("check_login \(entry.name) → \(status)")
        logLine("finksafe-broker", "check_login \(entry.id) -> \(status)")
        record(entry, nil, status)
        return statusReply(status)

    case "request":
        guard case .string(let reference)? = request["entry"], let entry = vault.snapshot().entry(reference) else {
            record(nil, "unbekannter Eintrag", "invalid_request")
            return statusReply("invalid_request")
        }
        let method = request["method"].map { String($0.text.prefix(10)) } ?? "?"
        if let refused = refuseDuringEmergency(method, entry: entry, record: record) { return refused }
        guard let routed = RoutedRequest(json: request) else {
            lastActivity.record("request \(entry.name) → invalid_request")
            record(entry, "\(method) (ungültige Anfrage)", "invalid_request")
            return statusReply("invalid_request")
        }
        let reply: JSON
        switch await grants.run(entry: entry.id, { await engine.request(entry, routed) }) {
        case .completed(let result): reply = result
        case .denied(let reason): reply = reason == .emergencyStop ? emergencyReply() : statusReply(reason.rawValue)
        }
        let result: String = if case .number(let code)? = reply["http_status"] { "HTTP \(Int(code))" } else { reply["status"]?.text ?? "?" }
        // Only method and validated path are logged: never bodies, queries or responses.
        lastActivity.record("request \(entry.name) \(routed.method) \(routed.path) → \(result)")
        logLine("finksafe-broker", "request \(entry.id) \(routed.method) \(routed.path) -> \(result)")
        var notes: [String] = []
        if case .number(let count)? = reply["redacted"] { notes.append("\(Int(count)) geschwärzt") }
        if reply["withheld"] != nil { notes.append("Binärdaten zurückgehalten") }
        record(entry, ([("\(routed.method) \(routed.path)")] + notes).joined(separator: " · "), result)
        return reply

    case "unlock":
        guard case .string(let secret)? = request["agent_key"], !secret.isEmpty else {
            record(nil, nil, "not_configured")
            return statusReply("not_configured")
        }
        guard let key = vault.verifyAgentKey(secret) else {
            lastActivity.record("unlock → abgelehnt")
            logLine("finksafe-broker", "unlock denied")
            record(nil, "ungültiger Schlüssel", "denied")
            return statusReply("denied")
        }
        // Not even a valid agent key opens anything during a Not-Aus.
        if let refused = refuseDuringEmergency(key.name, record: record) {
            lastActivity.record("unlock „\(key.name)“ → Not-Aus")
            logLine("finksafe-broker", "unlock by key \(key.id) refused: emergency stop")
            return refused
        }
        let known = Set(vault.snapshot().entries.map(\.id))
        let scope = key.entries.map { Set($0).intersection(known) }
        guard let grant = grants.grant(entries: scope, duration: GrantController.maximumDuration, source: "Agentenschlüssel „\(key.name)“") else {
            record(nil, key.name, "denied")
            return statusReply("denied")
        }
        let names = vault.snapshot().entries.filter { grant.entries?.contains($0.id) ?? true }.map { JSON.string($0.name) }
        lastActivity.record("unlock „\(key.name)“ → \(names.count) Einträge")
        logLine("finksafe-broker", "unlock by key \(key.id) for \(names.count) entries")
        record(nil, "\(key.name): \(scope == nil ? "alle Einträge" : "\(names.count) Einträge"), 3600 s", "unlocked")
        return .object(["status": .string("unlocked"), "entries": .array(names), "remaining": .number(GrantController.maximumDuration)])

    case "request_access":
        return await requestAccess(request, actor: actor, record: record)

    case "exec":
        return await execCommand(request, actor: actor, record: record)

    case "toolbox":
        record(nil, "\(toolbox.count) Werkzeuge", "ok")
        return toolboxJSON()

    case "remote_admin":
        return await remoteAdmin(request, record: record)

    case "lock":
        grants.lock()
        engine.invalidateAll()
        lastActivity.record("lock (Agent)")
        logLine("finksafe-broker", "locked by agent")
        record(nil, "alle Freigaben beendet", "locked")
        return statusReply("locked")

    default:
        return statusReply("invalid_request")
    }
}

let serverQueue = DispatchQueue(label: "broker.server")
let listener: LoopbackListener
do {
    listener = try Loopback.listener(port: profile.brokerPort)
} catch {
    fail("cannot create listener on 127.0.0.1:\(profile.brokerPort)", code: 75)
}
listener.newConnectionHandler = { connection in
    // All callbacks for this connection run on serverQueue, so plain captured vars are safe.
    var buffer = Data()
    var requested = false
    connection.start(queue: serverQueue)
    serverQueue.asyncAfter(deadline: .now() + 15) { if !requested { connection.cancel() } }
    func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
            if let data { buffer.append(data) }
            guard error == nil, buffer.count <= maxRequestBytes else { connection.cancel(); return }
            guard let newline = buffer.firstIndex(of: 0x0A) else {
                if complete { connection.cancel() } else { receive() }
                return
            }
            requested = true
            let request = JSON(data: Data(buffer[buffer.startIndex..<newline])) ?? .null
            Task {
                var data = await answer(request).data()
                data.append(0x0A)
                connection.send(content: data, completion: .contentProcessed { _ in
                    Loopback.closeAfterPeer(connection, on: serverQueue)
                })
            }
        }
    }
    receive()
}
guard Loopback.start(listener, on: serverQueue) else {
    print(#"{"event":"error","error":"listen_failed"}"#)
    fail("cannot listen on 127.0.0.1:\(profile.brokerPort) (already in use?)", code: 75)
}
logLine("finksafe-broker", "profile \(profile.name), \(plugins.count) plugins, vault \(vault.readable ? "ok" : "unreadable"), listening on 127.0.0.1:\(profile.brokerPort), locked")
ApprovalServer.startEventually(port: profile.approvalPort)
startSyncTimer()

// MARK: control channel (app)

let outputLock = NSLock()

func reply(_ object: JSON) {
    var data = object.data()
    data.append(0x0A)
    outputLock.withLock { try? FileHandle.standardOutput.write(contentsOf: data) }
}

/// The control channel is a plain thread; async work is awaited by blocking it.
func blocking<T: Sendable>(_ work: @escaping @Sendable () async -> T) -> T {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<T>()
    Task {
        box.value = await work()
        semaphore.signal()
    }
    semaphore.wait()
    return box.value!
}

final class Box<T>: @unchecked Sendable { var value: T? }

let iso = ISO8601DateFormatter()

func statusPayload() -> [String: JSON] {
    let data = vault.snapshot()
    let entries = data.entries.map { entry -> JSON in
        let plugin = plugins[entry.plugin]
        var values: [String: JSON] = [:]
        var secrets: [String: JSON] = [:]
        var passkeys: [String: JSON] = [:]
        for field in plugin?.fields ?? [] {
            switch field.type {
            case .text, .url: values[field.key] = entry.values[field.key].map { .string($0) } ?? .null
            case .secret, .totp: secrets[field.key] = .bool(!(entry.values[field.key] ?? "").isEmpty)
            case .passkey:
                passkeys[field.key] = entry.passkeys[field.key].map {
                    .object(["created": .string(iso.string(from: $0.created)), "rp_id": .string($0.rpID)])
                } ?? .null
            }
        }
        let granted: Bool = if case .granted = grants.access(entry.id) { true } else { false }
        return .object([
            "id": .string(entry.id), "name": .string(entry.name), "plugin": .string(entry.plugin),
            "values": .object(values), "secrets": .object(secrets), "passkeys": .object(passkeys), "granted": .bool(granted),
            "commands": rememberedJSON(entry),
        ])
    }
    let activeGrants = grants.active().map { item -> JSON in
        .object([
            "id": .string(item.grant.id), "source": .string(item.grant.source),
            "entries": item.grant.entries.map { .array($0.sorted().map { .string($0) }) } ?? .null,
            "remaining": .number(item.remaining.rounded(.up)),
        ])
    }
    let keys = data.agentKeys.map { key -> JSON in
        .object([
            "id": .string(key.id), "name": .string(key.name),
            "entries": key.entries.map { .array($0.map { .string($0) }) } ?? .null,
            "created": .string(iso.string(from: key.created)),
        ])
    }
    var payload: [String: JSON] = [
        "ok": .bool(true), "vault": .string(vault.readable ? "ok" : "unreadable"),
        "plugins": .array(plugins.values.sorted { $0.name < $1.name }.map { JSON(any: $0.summary) }),
        "entries": .array(entries), "grants": .array(activeGrants), "agent_keys": .array(keys), "last_activity": .null,
    ]
    payload.merge(remoteStatus()) { _, new in new }
    payload["sync"] = syncStatusJSON()
    payload["notaus"] = emergencyJSON()
    if let last = lastActivity.snapshot() {
        payload["last_activity"] = .object(["label": .string(last.label), "seconds_ago": .number(Double(last.secondsAgo))])
    }
    return payload
}

func status(adding extra: [String: JSON] = [:]) -> JSON {
    .object(statusPayload().merging(extra) { _, new in new })
}

func failure(_ code: String) -> JSON { .object(["ok": .bool(false), "error": .string(code)]) }

func slug(_ name: String, existing: Set<String>) -> String {
    let lowered = name.lowercased().map { ($0.isASCII && ($0.isLetter || $0.isNumber)) ? String($0) : "-" }.joined()
    let base = String(lowered.split(separator: "-").joined(separator: "-").prefix(36))
    let root = base.isEmpty ? "eintrag" : base
    var candidate = root
    var counter = 2
    while existing.contains(candidate) {
        candidate = "\(root)-\(counter)"
        counter += 1
    }
    return candidate
}

func entryAndField(_ request: JSON, type: FieldType) -> (VaultEntry, PluginField)? {
    guard case .string(let id)? = request["id"], case .string(let key)? = request["field"],
          let entry = vault.snapshot().entries.first(where: { $0.id == id }),
          let field = plugins[entry.plugin]?.field(key), field.type == type else { return nil }
    return (entry, field)
}

/// One control op. `actor` is the app (stdin, macOS) or the user of finksafe-cli (admin socket, Linux).
func handle(_ request: JSON, actor: JSON = appActor) -> JSON {
    guard case .string(let op)? = request["op"] else { return failure("bad_request") }
    switch op {
    case "status":
        return status()

    case "audit_log":
        let limit: Int = if case .number(let value)? = request["limit"] { Int(value) } else { 200 }
        let before: Int? = if case .number(let value)? = request["before_seq"] { Int(value) } else { nil }
        let entry: String? = if case .string(let value)? = request["entry"] { value } else { nil }
        let agent: String? = if case .string(let value)? = request["agent"] { value } else { nil }
        let actions: Set<String>? = if case .array(let items)? = request["actions"] {
            Set(items.compactMap { if case .string(let value) = $0 { value } else { nil } })
        } else { nil }
        let page = audit.page(limit: limit, beforeSeq: before, entry: entry, agent: agent, actions: actions)
        return .object([
            "ok": .bool(true), "integrity": .string(page.integrity.rawValue),
            "broken_at": page.brokenAt.map { .number(Double($0)) } ?? .null,
            "total": .number(Double(page.total)), "agents": .array(page.agents.map { .string($0) }),
            "records": .array(page.records),
        ])

    case "reload_vault":
        vault.reload(allowPrompt: true)
        engine.invalidateAll()
        return vault.readable ? status() : failure("vault_unreadable")

    case "save_entry":
        guard case .object(let input)? = request["entry"], case .string(let name)? = input["name"],
              !name.trimmingCharacters(in: .whitespaces).isEmpty, name.count <= 80,
              case .string(let pluginID)? = input["plugin"] else { return failure("invalid_entry") }
        guard let plugin = plugins[pluginID] else { return failure("unknown_plugin") }
        var values: [String: JSON] = [:]
        if case .object(let object)? = input["values"] { values = object }
        do {
            let id = try vault.mutate { data -> String in
                let existingID: String? = if case .string(let id)? = input["id"] { id } else { nil }
                var entry: VaultEntry
                if let existingID {
                    guard let found = data.entries.first(where: { $0.id == existingID }) else { throw VaultFailure("unknown_entry") }
                    guard found.plugin == pluginID else { throw VaultFailure("invalid_entry") }
                    entry = found
                } else {
                    entry = VaultEntry(
                        id: slug(name, existing: Set(data.entries.map(\.id))), name: "", plugin: pluginID,
                        values: [:], passkeys: [:], created: Date()
                    )
                }
                entry.name = name.trimmingCharacters(in: .whitespaces)
                for (key, value) in values {
                    guard let field = plugin.field(key), field.type != .passkey else { throw VaultFailure("invalid_entry") }
                    switch value {
                    case .null:
                        entry.values.removeValue(forKey: key)
                    case .string(let text) where text.isEmpty:
                        entry.values.removeValue(forKey: key)
                    case .string(let text) where text.count <= 8192:
                        if field.type == .totp {
                            guard let totp = TOTP.parse(text) else { throw VaultFailure("invalid_totp") }
                            entry.values[key] = totp.uri
                        } else {
                            entry.values[key] = field.type == .secret ? text : text.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    default:
                        throw VaultFailure("invalid_entry")
                    }
                }
                for field in plugin.fields where field.required && field.type != .passkey && field.defaultValue == nil
                    && (entry.values[field.key] ?? "").isEmpty {
                    throw VaultFailure("invalid_entry")
                }
                if let index = data.entries.firstIndex(where: { $0.id == entry.id }) {
                    data.entries[index] = entry
                } else {
                    data.entries.append(entry)
                }
                return entry.id
            }
            engine.invalidate(id)
            logLine("finksafe-broker", "entry \(id) saved")
            return status(adding: ["saved_id": .string(id)])
        } catch let problem as VaultFailure {
            return failure(problem.code)
        } catch {
            return failure("keychain_failed")
        }

    case "delete_entry":
        guard case .string(let id)? = request["id"] else { return failure("bad_request") }
        do {
            try vault.mutate { data in
                data.entries.removeAll { $0.id == id }
                data.agentKeys = data.agentKeys.map { key in
                    StoredAgentKey(id: key.id, name: key.name, hash: key.hash, entries: key.entries?.filter { $0 != id }, created: key.created)
                }
            }
            engine.invalidate(id)
            logLine("finksafe-broker", "entry \(id) deleted")
            return status()
        } catch let problem as VaultFailure {
            return failure(problem.code)
        } catch {
            return failure("keychain_failed")
        }

    case "check_entry":
        guard case .string(let id)? = request["id"], let entry = vault.snapshot().entries.first(where: { $0.id == id }) else {
            return failure("unknown_entry")
        }
        let result = blocking { await engine.check(entry) }
        lastActivity.record("Verbindung testen \(entry.name) → \(result.rawValue)")
        logLine("finksafe-broker", "check_entry \(id) -> \(result.rawValue)")
        return .object(["ok": .bool(true), "result": .string(result.rawValue)])

    case "copy_secret":
        // The app asks only after Touch ID and puts the value on this Mac's clipboard for a short time.
        guard let (entry, field) = entryAndField(request, type: .secret) else { return failure("unknown_entry") }
        guard let value = entry.values[field.key], !value.isEmpty else { return failure("not_configured") }
        return .object(["ok": .bool(true), "value": .string(value)])

    case "totp_code":
        guard let (entry, field) = entryAndField(request, type: .totp) else { return failure("unknown_entry") }
        guard let totp = entry.values[field.key].flatMap(TOTP.parse) else { return failure("not_configured") }
        let now = Date()
        return .object(["ok": .bool(true), "code": .string(totp.code(at: now)), "remaining": .number(Double(totp.secondsRemaining(at: now)))])

    case "passkey_create":
        guard let (entry, field) = entryAndField(request, type: .passkey) else { return failure("unknown_entry") }
        guard !(plugins[entry.plugin]?.passkeyRegistration.isEmpty ?? true) else { return failure("no_registration_flow") }
        let outcome: Result<StoredPasskey, EngineFailure> = blocking {
            do {
                return .success(try await engine.createPasskey(entry, field: field.key))
            } catch let problem as EngineFailure {
                return .failure(problem)
            } catch {
                return .failure(.unavailable("\(error)"))
            }
        }
        switch outcome {
        case .success(let passkey):
            do {
                try vault.mutate { data in
                    guard let index = data.entries.firstIndex(where: { $0.id == entry.id }) else { throw VaultFailure("unknown_entry") }
                    data.entries[index].passkeys[field.key] = passkey
                }
            } catch {
                return failure("keychain_failed")
            }
            engine.invalidate(entry.id)
            logLine("finksafe-broker", "passkey created for \(entry.id)")
            return status()
        case .failure(let problem):
            logLine("finksafe-broker", "passkey_create \(entry.id) failed: \(problem.status)")
            return failure(problem == .invalidCredentials ? "login_failed" : (problem.status == "login_failed" ? "registration_failed" : problem.status))
        }

    case "passkey_delete":
        guard let (entry, field) = entryAndField(request, type: .passkey) else { return failure("unknown_entry") }
        do {
            try vault.mutate { data in
                guard let index = data.entries.firstIndex(where: { $0.id == entry.id }) else { return }
                data.entries[index].passkeys.removeValue(forKey: field.key)
            }
            engine.invalidate(entry.id)
            return status()
        } catch {
            return failure("keychain_failed")
        }

    case "grant":
        guard !vault.emergencyActive else { return failure(DenyReason.emergencyStop.rawValue) }
        let seconds: Double = if case .number(let value)? = request["seconds"] { value } else { GrantController.maximumDuration }
        var scope: Set<String>?
        if case .array(let ids)? = request["entries"] {
            let known = Set(vault.snapshot().entries.map(\.id))
            let wanted = Set(ids.compactMap { if case .string(let id) = $0 { id } else { nil } })
            guard wanted.count == ids.count, wanted.isSubset(of: known), !wanted.isEmpty else { return failure("unknown_entry") }
            scope = wanted
        }
        let source = actor == appActor ? "Touch ID" : "finksafe-cli (\(actor["name"]?.text ?? "?"))"
        guard seconds <= GrantController.maximumDuration,
              let grant = grants.grant(entries: scope, duration: seconds, source: source) else { return failure("invalid_duration") }
        lastActivity.record("Freigabe per \(source) (\(scope.map { "\($0.count) Einträge" } ?? "alle"))")
        logLine("finksafe-broker", "granted \(grant.id) for \(Int(grant.expiresAt - SystemContinuousClock().now()))s, \(scope.map { "\($0.count) entries" } ?? "all entries")")
        return status()

    case "lock":
        grants.lock()
        engine.invalidateAll()
        lastActivity.record("Gesperrt")
        logLine("finksafe-broker", "locked manually")
        return status()

    case "create_agent_key":
        guard case .string(let name)? = request["name"], !name.trimmingCharacters(in: .whitespaces).isEmpty, name.count <= 60 else {
            return failure("invalid_name")
        }
        var scope: [String]?
        if case .array(let ids)? = request["entries"] {
            let known = Set(vault.snapshot().entries.map(\.id))
            scope = ids.compactMap { if case .string(let id) = $0 { id } else { nil } }
            guard let list = scope, !list.isEmpty, Set(list).isSubset(of: known) else { return failure("unknown_entry") }
        }
        do {
            let created = try vault.createAgentKey(name: name.trimmingCharacters(in: .whitespaces), entries: scope)
            logLine("finksafe-broker", "agent key \(created.record.id) created")
            return status(adding: ["key": .string(created.secret), "key_id": .string(created.record.id)])
        } catch let problem as VaultFailure {
            return failure(problem.code)
        } catch {
            return failure("keychain_failed")
        }

    case "revoke_agent_key":
        guard case .string(let id)? = request["id"] else { return failure("bad_request") }
        do {
            try vault.mutate { $0.agentKeys.removeAll { $0.id == id } }
            logLine("finksafe-broker", "agent key \(id) revoked")
            return status()
        } catch {
            return failure("keychain_failed")
        }

    case "delete_vault":
        guard profile.allowsVaultDeletion else { return failure("not_allowed") }
        do {
            try vault.removeAll()
            grants.lock()
            engine.invalidateAll()
            return status()
        } catch {
            return failure("keychain_failed")
        }

    default:
        return handleRemote(op, request, actor: actor) ?? handleSync(op, request) ?? handleEmergency(op, actor: actor) ?? failure("unknown_op")
    }
}

/// App actions in the audit log; names come from the vault state before the action (deletions).
func auditAppAction(_ request: JSON, _ response: JSON, before: VaultData, started: Date, actor: JSON = appActor) {
    // Approvals and denials write their own records (with the requesting agent).
    guard case .string(let op)? = request["op"], !["status", "audit_log", "delete_vault", "approve_request", "deny_request", "sync_status",
                                                      "command_approve", "command_forget", "toolbox", "notaus_trigger",
                                                      "notaus_lift"].contains(op) else { return }
    let after = vault.snapshot()
    func entry(_ id: String?) -> (id: String, name: String)? {
        guard let id, let found = after.entries.first(where: { $0.id == id }) ?? before.entries.first(where: { $0.id == id }) else { return nil }
        return (found.id, found.name)
    }
    let requestID: String? = if case .string(let id)? = request["id"] { id } else { nil }
    let field: String? = if case .string(let key)? = request["field"] { key } else { nil }
    var target = entry(requestID)
    var detail: String?
    switch op {
    case "save_entry":
        let inputID: String? = if case .string(let id)? = request["entry"]?["id"] { id } else { nil }
        let saved: String? = if case .string(let id)? = response["saved_id"] { id } else { nil }
        target = entry(saved ?? inputID)
        let plugin = request["entry"]?["plugin"].map(\.text) ?? "?"
        detail = "\(inputID == nil ? "neu" : "geändert") · \(plugins[plugin]?.name ?? plugin)"
    case "totp_code", "passkey_create", "passkey_delete", "copy_secret":
        detail = field
    case "grant":
        let seconds: Int = if case .number(let value)? = request["seconds"] { Int(value) } else { 3600 }
        if case .array(let ids)? = request["entries"] {
            if ids.count == 1 { target = entry(ids[0].text) }
            detail = "\(ids.count) Einträge, \(seconds) s"
        } else {
            detail = "alle Einträge, \(seconds) s"
        }
    case "create_agent_key":
        let scope: String = if case .array(let ids)? = request["entries"] { "\(ids.count) Einträge" } else { "alle Einträge" }
        detail = "\(request["name"]?.text ?? "?") (\(scope))"
    case "revoke_agent_key":
        target = nil
        detail = before.agentKeys.first { $0.id == requestID }?.name ?? requestID
    case "lock":
        detail = "alle Freigaben beendet"
    case "remote_save":
        detail = request["host"]?.text
    case "remote_enroll":
        detail = "Einrichtungslink erstellt"
    case "remote_credential_delete", "remote_credential_rename":
        target = nil
        detail = before.remote?.credentials.first { $0.id == requestID }?.name ?? requestID
    case "sync_create", "sync_join":
        detail = request["folder"].map { URL(fileURLWithPath: $0.text).lastPathComponent }
    case "sync_approve", "sync_remove":
        detail = syncEngine.status().members.first { $0.id == request["member"]?.text }?.name
            ?? syncEngine.status().pending.first { $0.id == request["member"]?.text }?.name ?? request["member"]?.text
    case "remote_pair":
        detail = "Kopplungslink erstellt"
    case "remote_apns_save":
        detail = "Schlüssel \(request["key_id"]?.text ?? "?") (Team \(request["team_id"]?.text ?? "?"))"
    case "remote_device_delete", "remote_device_rename":
        target = nil
        detail = before.remote?.devices.first { $0.id == requestID }?.name ?? requestID
    default:
        break
    }
    let result: String
    if case .bool(false)? = response["ok"] {
        result = response["error"]?.text ?? "error"
    } else if case .string(let value)? = response["result"] {
        result = value
    } else {
        result = "ok"
    }
    audit.append(actor: actor, action: op, entry: target, detail: detail, result: result, durationMs: milliseconds(since: started))
}

/// A control request as the app (or finksafe-cli) sends it: handled, audited, synced, `id` echoed.
func control(_ request: JSON, actor: JSON) -> JSON {
    let started = Date()
    let before = vault.snapshot()
    var response = handle(request, actor: actor)
    auditAppAction(request, response, before: before, started: started, actor: actor)
    if case .string(let op)? = request["op"], syncTriggeringOps.contains(op), response["ok"] != .bool(false) { scheduleSync(op) }
    if case .object(var object) = response, let id = request["id"] {
        object["id"] = id
        response = .object(object)
    }
    return response
}

#if os(Linux)
// Headless: no app, no stdin channel. finksafe-cli manages the broker over the admin socket.
AdminSocket.start(path: adminSocketPath, group: adminGroup)
logLine("finksafe-broker", "ready, admin socket \(adminSocketPath) (group \(adminGroup))")
#else
Thread {
    while let line = readLine(strippingNewline: true) {
        guard let request = JSON(data: Data(line.utf8)), case .object = request else {
            reply(failure("bad_request"))
            continue
        }
        reply(control(request, actor: appActor))
    }
    // The app closed the pipe (quit or crash): no grant may outlive it.
    logLine("finksafe-broker", "control channel closed, exiting")
    exit(0)
}.start()

reply(.object(["event": .string("ready"), "profile": .string(profile.name), "port": .number(Double(profile.brokerPort))]))
#endif
dispatchMain()

final class LastActivity: @unchecked Sendable {
    private let mutex = NSLock()
    private var entry: (label: String, at: Double)?
    private let clock = SystemContinuousClock()

    func record(_ label: String) { mutex.withLock { entry = (label, clock.now()) } }

    func snapshot() -> (label: String, secondsAgo: Int)? {
        mutex.withLock { entry.map { ($0.label, Int(clock.now() - $0.at)) } }
    }
}
