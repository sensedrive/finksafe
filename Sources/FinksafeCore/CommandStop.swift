// Not-Aus for commands (ADR 0009, ADR 0006): what the broker holds between asking and running a command, and the
// switch that ends every running command with its process group at once instead of at its time limit.
import Foundation

/// What an open command request will run once approved. In memory only, like the desk.
public struct PlannedCommand: Sendable {
    public let entryID: String
    public let spec: CommandSpec
    public let input: String?
    public let timeout: Double

    public init(entryID: String, spec: CommandSpec, input: String?, timeout: Double) {
        self.entryID = entryID
        self.spec = spec
        self.input = input
        self.timeout = timeout
    }
}

public final class CommandPlans: @unchecked Sendable {
    private let lock = NSLock()
    private var plans: [String: PlannedCommand] = [:]   // request id → plan, removed when run or ended

    public init() {}

    public func put(_ id: String, _ plan: PlannedCommand) { lock.withLock { plans[id] = plan } }
    public func peek(_ id: String) -> PlannedCommand? { lock.withLock { plans[id] } }
    /// Single use: an approved request runs exactly once.
    public func take(_ id: String) -> PlannedCommand? { lock.withLock { plans.removeValue(forKey: id) } }
    public func prune(keeping ids: Set<String>) { lock.withLock { plans = plans.filter { ids.contains($0.key) } } }
    /// Not-Aus: open and once-approved commands are dropped; none of them runs anymore. Returns how many.
    @discardableResult
    public func discardAll() -> Int {
        lock.withLock {
            defer { plans.removeAll() }
            return plans.count
        }
    }
}

/// Stops one command from outside: `CommandRunner` kills its process group and throws `ExecError.stopped`.
public final class CommandStop: @unchecked Sendable {
    private let lock = NSLock()
    private var stopped = false

    public init() {}

    public func stop() { lock.withLock { stopped = true } }
    public var isStopped: Bool { lock.withLock { stopped } }
}

/// Every command running right now, so the Not-Aus can end them all.
public final class RunningCommands: @unchecked Sendable {
    private let lock = NSLock()
    private var running: [UInt64: CommandStop] = [:]
    private var counter: UInt64 = 0

    public init() {}

    public var count: Int { lock.withLock { running.count } }

    /// Runs `body` with a stop switch that `stopAll` reaches while it runs.
    public func track<T>(_ body: (CommandStop) async throws -> T) async rethrows -> T {
        let stop = CommandStop()
        let id = lock.withLock { () -> UInt64 in
            counter += 1
            running[counter] = stop
            return counter
        }
        defer { lock.withLock { _ = running.removeValue(forKey: id) } }
        return try await body(stop)
    }

    /// Stops every running command; returns how many were running.
    @discardableResult
    public func stopAll() -> Int {
        let all = lock.withLock { Array(running.values) }
        all.forEach { $0.stop() }
        return all.count
    }
}
