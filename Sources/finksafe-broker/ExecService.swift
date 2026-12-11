// Commands run by Finksafe for agents (docs/adr/0006): the agent names a command, a human confirms it exactly as it
// will run (once or remembered on the entry), the broker runs it with the secret injected and returns scrubbed output.
import FinksafeCore
import Foundation

let toolbox: [String: ToolProfile] = {
    let directories = profile.toolboxDirectories.filter { FileManager.default.fileExists(atPath: $0.path) }
    do {
        return try Toolbox.load(directories: directories)
    } catch {
        fail("toolbox error: \(error)", code: 65)
    }
}()

let commandPlans = CommandPlans()
/// Commands running right now; the Not-Aus ends them with their process group.
let runningCommands = RunningCommands()

// MARK: display

func commandDisplay(_ spec: CommandSpec, entry: VaultEntry) -> [String] {
    guard let plugin = plugins[entry.plugin] else { return spec.argv }
    return CommandPlanner.display(spec, entry: entry, plugin: plugin)
}

/// What approvers see: shared by the app, the iPhone and the approval page.
func commandJSON(_ spec: CommandSpec, entry: VaultEntry, risks: [CommandRisk], profile tool: ToolProfile?) -> JSON {
    .object([
        "entry": .string(entry.id), "entry_name": .string(entry.name),
        "argv_display": .array(commandDisplay(spec, entry: entry).map { .string($0) }),
        "env_keys": .array(spec.env.keys.sorted().map { .string($0) }),
        "stdin": .bool(spec.stdin != nil), "files": .array(spec.files.keys.sorted().map { .string($0) }),
        "cwd": spec.cwd.map { .string($0) } ?? .null,
        "tool": (tool?.name ?? spec.tool).map { .string($0) } ?? .null,
        "risks": .array(risks.map { .object(["code": .string($0.code), "text": .string($0.text)]) }),
        "persists": tool?.persists.map { .string($0) } ?? .null,
    ])
}

func commandSummary(_ request: ApprovalDesk.Request) -> String {
    let argv: [String] = if case .array(let items)? = request.command?["argv_display"] { items.map(\.text) } else { [] }
    let text = argv.joined(separator: " ")
    let entry = request.command?["entry_name"]?.text ?? entryNames(request.entries).first ?? "?"
    return "Befehl „\(text.count > 120 ? String(text.prefix(119)) + "…" : text)“ für \(entry)"
}

func rememberedJSON(_ entry: VaultEntry) -> JSON {
    .array(entry.commands.map { command in
        .object([
            "id": .string(command.id), "argv_display": .array(commandDisplay(command.spec, entry: entry).map { .string($0) }),
            "tool": command.spec.tool.map { .string($0) } ?? .null, "cwd": command.spec.cwd.map { .string($0) } ?? .null,
            "created": .string(iso.string(from: command.created)),
            "last_used": command.lastUsed.map { .string(iso.string(from: $0)) } ?? .null,
            "uses": .number(Double(command.uses)),
        ])
    })
}

// MARK: toolbox

func toolboxJSON() -> JSON {
    let entries = vault.snapshot().entries
    let tools = toolbox.values.sorted { $0.name.localizedCompare($1.name) == .orderedAscending }.map { tool -> JSON in
        let path = tool.binaries.lazy.compactMap { CommandRunner.resolve($0) }.first
        return .object([
            "id": .string(tool.id), "name": .string(tool.name), "binaries": .array(tool.binaries.map { .string($0) }),
            "installed": .bool(path != nil), "path": path.map { .string($0) } ?? .null,
            "entries": .array(entries.filter { tool.plugins.contains($0.plugin) }.map { .string($0.id) }),
            "examples": .array(tool.examples.map { .array($0.map { .string($0) }) }),
            "help": tool.help.map { .string($0) } ?? .null, "persists": tool.persists.map { .string($0) } ?? .null,
            "install": .object(tool.install.mapValues { .string($0) }),
        ])
    }
    return .object(["status": .string("ok"), "tools": .array(tools)])
}

// MARK: request channel

private func strings(_ value: JSON?, max: Int, length: Int) -> [String]? {
    guard case .array(let items)? = value, items.count <= max else { return nil }
    var out: [String] = []
    for item in items {
        guard case .string(let text) = item, text.utf8.count <= length else { return nil }
        out.append(text)
    }
    return out
}

private func stringMap(_ value: JSON?, max: Int) -> [String: String]? {
    guard let value else { return [:] }
    guard case .object(let object) = value, object.count <= max else { return nil }
    var out: [String: String] = [:]
    for (key, item) in object {
        guard case .string(let text) = item, (1...128).contains(key.utf8.count), text.utf8.count <= 65_536 else { return nil }
        out[key] = text
    }
    return out
}

func execResultJSON(_ result: ExecResult) -> JSON {
    .object([
        "status": .string("ok"), "exit_code": result.exitCode.map { .number(Double($0)) } ?? .null,
        "stdout": .string(result.stdout), "stderr": .string(result.stderr), "truncated": .bool(result.truncated),
        "redacted": .number(Double(result.redacted)), "timed_out": .bool(result.timedOut),
        "duration_ms": .number(Double(result.durationMs)),
    ])
}

/// Request op `exec`. `record` writes the agent's audit record (detail, result).
func execCommand(_ request: JSON, actor: JSON, record: (VaultEntry?, String?, String) -> Void) async -> JSON {
    let wait: Double = if case .number(let value)? = request["wait_seconds"], value.isFinite { min(max(value, 0), 120) } else { 60 }
    // Not-Aus: nothing starts, no request opens, a waiting follow-up gets the same answer.
    let named: VaultEntry? = if case .string(let reference)? = request["entry"] { vault.snapshot().entry(reference) } else { nil }
    if let refused = refuseDuringEmergency(named == nil ? nil : "Befehl", entry: named, record: record) {
        if case .string(let id)? = request["request_id"] { endCommandRequest(id) }
        return refused
    }

    // Follow-up on a request: pending → wait; approved → run once (then already_used); denied/expired → that status.
    if case .string(let id)? = request["request_id"] {
        guard desk.request(id)?.isCommand == true else {
            record(nil, "unbekannte Befehlsanfrage", "invalid_request")
            return statusReply("invalid_request")
        }
        _ = await desk.wait(id, timeout: wait)
        return await finishRequest(id, actor: actor, record: record)
    }

    guard case .string(let reference)? = request["entry"], let entry = vault.snapshot().entry(reference),
          let plugin = plugins[entry.plugin] else {
        record(nil, "unbekannter Eintrag", "invalid_request")
        return statusReply("invalid_request")
    }
    guard let argv = strings(request["argv"], max: 200, length: 8_192), !argv.isEmpty,
          let env = stringMap(request["env"], max: 50), let files = stringMap(request["files"], max: 20) else {
        record(entry, "ungültiger Befehl", "invalid_request")
        return statusReply("invalid_request")
    }
    func text(_ key: String, limit: Int) -> String?? {
        switch request[key] {
        case nil, .null?: return .some(nil)
        case .string(let value)? where value.utf8.count <= limit: return .some(value)
        default: return nil
        }
    }
    guard let tool = text("tool", limit: 64), let stdin = text("stdin", limit: 65_536), let cwd = text("cwd", limit: 4_096),
          let input = text("input", limit: 1 << 20), let reasonText = text("reason", limit: 2_000) else {
        record(entry, "ungültiger Befehl", "invalid_request")
        return statusReply("invalid_request")
    }
    let timeout: Double = if case .number(let value)? = request["timeout_seconds"], value.isFinite { min(max(value.rounded(), 1), 600) } else { 120 }

    let planned: (spec: CommandSpec, risks: [CommandRisk], profile: ToolProfile?)
    do {
        let execRequest = ExecRequest(tool: tool, argv: argv, env: env, stdin: stdin, files: files, cwd: cwd, input: input, timeout: timeout)
        planned = try CommandPlanner.plan(entry: entry, plugin: plugin, request: execRequest, toolbox: toolbox)
    } catch let problem as ExecError {
        record(entry, argv.first.map { "„\($0)“" }, problem.code)
        return statusReply(problem.code)
    } catch {
        record(entry, nil, "invalid_request")
        return statusReply("invalid_request")
    }
    let display = commandDisplay(planned.spec, entry: entry).joined(separator: " ")

    // Remembered: runs while the entry is granted, without asking.
    if entry.commands.contains(where: { $0.id == planned.spec.fingerprint }) {
        let plan = PlannedCommand(entryID: entry.id, spec: planned.spec, input: input, timeout: timeout)
        switch await grants.run(entry: entry.id, { await runPlanned(plan, actor: actor, remembered: true) }) {
        case .completed(let reply): return reply
        case .denied(.emergencyStop):
            record(entry, display, DenyReason.emergencyStop.rawValue)
            return emergencyReply()
        case .denied(let reason):
            record(entry, display, reason.rawValue)
            return .object([
                "status": .string(reason.rawValue),
                "hint": .string("Gemerkter Befehl – braucht eine Freigabe des Eintrags (request_access) oder einen Agentenschlüssel."),
            ])
        }
    }

    let command = commandJSON(planned.spec, entry: entry, risks: planned.risks, profile: planned.profile)
    guard let opened = desk.openCommand(entry: entry.id, command: command, reason: reasonText ?? "", agent: actor) else {
        record(entry, display, "too_many_requests")
        return statusReply("too_many_requests")
    }
    commandPlans.put(opened.id, PlannedCommand(entryID: entry.id, spec: planned.spec, input: input, timeout: timeout))
    // Not-Aus triggered while this request was being planned: the lockdown did not see it yet, so it ends here, before
    // anyone is asked (the vault flag is set before the lockdown denies, so one of the two always catches it).
    if let refused = refuseDuringEmergency(display, entry: entry, record: record) {
        endCommandRequest(opened.id)
        return refused
    }
    record(entry, display, "pending")
    lastActivity.record("Befehl angefragt von \(agentName(opened)): \(entry.name)")
    logLine("finksafe-broker", "command request \(opened.id.prefix(6))… for \(entry.id)")
    if let settings = vault.snapshot().remote { Task { await pushRequest(opened, settings: settings) } }

    _ = await desk.wait(opened.id, timeout: wait)
    return await finishRequest(opened.id, actor: actor, record: record)
}

/// Not-Aus: the command request ends for good – its plan is dropped and, if it is still open (it opened while the
/// Not-Aus was being triggered), it is denied, so nobody sees it waiting during the Not-Aus.
private func endCommandRequest(_ id: String) {
    _ = commandPlans.take(id)
    if desk.request(id)?.isCommand == true { denyForEmergency(id) }
}

/// Approved → run once (consumes the plan); pending → approval_required; denied/expired → that status.
private func finishRequest(_ id: String, actor: JSON, record: (VaultEntry?, String?, String) -> Void) async -> JSON {
    // Not-Aus while waiting: the request was denied and its plan dropped; an approved one does not run either.
    if let refused = refuseDuringEmergency("Befehl", record: record) {
        endCommandRequest(id)
        return refused
    }
    guard let current = desk.request(id) else { return statusReply("expired") }
    switch current.state {
    case .pending:
        return .object([
            "status": .string("approval_required"), "request_id": .string(id),
            "expires_in": .number(max(0, (current.expiresAt - SystemContinuousClock().now()).rounded(.up))),
            "risks": current.command?["risks"] ?? .array([]),
            "hint": .string("Der Mensch muss den Befehl bestätigen (Mac, iPhone oder Freigabeseite). Danach erneut mit request_id aufrufen."),
        ])
    case .denied, .expired:
        _ = commandPlans.take(id)
        return statusReply(current.state.rawValue)
    case .approved:
        guard let plan = commandPlans.take(id) else { return statusReply("already_used") }
        return await runPlanned(plan, actor: actor, remembered: false)
    }
}

private func runPlanned(_ plan: PlannedCommand, actor: JSON, remembered: Bool) async -> JSON {
    let started = Date()
    guard let entry = vault.snapshot().entries.first(where: { $0.id == plan.entryID }), let plugin = plugins[entry.plugin] else {
        return statusReply("invalid_request")
    }
    let display = commandDisplay(plan.spec, entry: entry).joined(separator: " ")
    let reply: JSON
    let result: String
    var notes: [String] = []
    do {
        let output = try await runningCommands.track { stop in
            // Registered first, then checked: a Not-Aus either finds this command in `runningCommands` or is seen here.
            if vault.emergencyActive { stop.stop() }
            return try await CommandRunner.run(plan.spec, entry: entry, plugin: plugin, input: plan.input, timeout: plan.timeout, stop: stop)
        }
        reply = execResultJSON(output)
        result = output.timedOut ? "timeout" : output.exitCode.map { "exit \($0)" } ?? "beendet"
        if output.redacted > 0 { notes.append("\(output.redacted) geschwärzt") }
        if output.truncated { notes.append("gekürzt") }
    } catch let problem as ExecError where problem == .stopped {
        // Not-Aus: the process group is gone; the agent gets no output, only why.
        reply = emergencyReply()
        result = DenyReason.emergencyStop.rawValue
    } catch let problem as ExecError {
        reply = statusReply(problem.code)
        result = problem.code
    } catch {
        reply = statusReply("spawn_failed")
        result = "spawn_failed"
    }
    if remembered {
        try? vault.mutate { data in
            guard let index = data.entries.firstIndex(where: { $0.id == plan.entryID }),
                  let command = data.entries[index].commands.firstIndex(where: { $0.id == plan.spec.fingerprint }) else { return }
            data.entries[index].commands[command].lastUsed = Date()
            data.entries[index].commands[command].uses += 1
        }
    }
    lastActivity.record("Befehl \(entry.name) → \(result)")
    logLine("finksafe-broker", "exec \(entry.id) \(plan.spec.fingerprint.prefix(8)) -> \(result)")
    audit.append(actor: actor, action: "exec", entry: (entry.id, entry.name),
                 detail: ([display] + notes + [remembered ? "gemerkt" : "einmalig bestätigt"]).joined(separator: " · "),
                 result: result, durationMs: milliseconds(since: started))
    return reply
}

// MARK: approval

/// Called by `approveRequest` for command requests.
func approveCommand(_ pending: ApprovalDesk.Request, by approver: Approver, remember: Bool, started: Date) -> Result<ApprovalDesk.Request, ApprovalError> {
    guard let plan = commandPlans.peek(pending.id), vault.snapshot().entries.contains(where: { $0.id == plan.entryID }) else {
        _ = desk.resolve(pending.id, as: .denied)
        _ = commandPlans.take(pending.id)
        return .failure(ApprovalError(code: "unknown_entry"))
    }
    if remember {
        do {
            try vault.mutate { data in
                guard let index = data.entries.firstIndex(where: { $0.id == plan.entryID }),
                      !data.entries[index].commands.contains(where: { $0.id == plan.spec.fingerprint }) else { return }
                data.entries[index].commands.append(RememberedCommand(id: plan.spec.fingerprint, spec: plan.spec, created: Date(), lastUsed: nil, uses: 0))
            }
        } catch {
            return .failure(ApprovalError(code: "keychain_failed"))
        }
    }
    guard let resolved = desk.resolve(pending.id, as: .approved, remember: remember) else { return .failure(ApprovalError(code: "not_pending")) }
    lastActivity.record("Befehl bestätigt: \(agentName(resolved))")
    logLine("finksafe-broker", "command request \(pending.id.prefix(6))… approved (\(approver.grantSource))\(remember ? ", remembered" : "")")
    audit.append(actor: approver.actor, action: "approve_request", entry: nil,
                 detail: "\(agentName(resolved)): \(commandSummary(resolved)) · \(remember ? "gemerkt" : "einmal")",
                 result: "approved", durationMs: milliseconds(since: started))
    if remember {
        let name = entryNames(resolved.entries).first ?? ""
        audit.append(actor: approver.actor, action: "command_remember", entry: resolved.entries.first.map { ($0, name) },
                     detail: commandSummary(resolved), result: "ok", durationMs: nil)
        scheduleSync("command_remember")
    }
    return .success(resolved)
}

/// Control op `command_forget {entry, command}` (app, CLI admin).
func forgetCommand(entry reference: String, command id: String, actor: JSON) -> JSON {
    guard let entry = vault.snapshot().entry(reference) else { return failure("unknown_entry") }
    guard let command = entry.commands.first(where: { $0.id == id }) else { return failure("unknown_command") }
    do {
        try vault.mutate { data in
            guard let index = data.entries.firstIndex(where: { $0.id == entry.id }) else { return }
            data.entries[index].commands.removeAll { $0.id == id }
        }
    } catch {
        return failure("keychain_failed")
    }
    audit.append(actor: actor, action: "command_forget", entry: (entry.id, entry.name),
                 detail: commandDisplay(command.spec, entry: entry).joined(separator: " "), result: "ok", durationMs: nil)
    return status()
}
