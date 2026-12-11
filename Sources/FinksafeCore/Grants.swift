import Foundation

public enum DenyReason: String, Sendable {
    case locked
    case expired
    /// Not-Aus (ADR 0009): ended for the whole Verbund until a human lifts it.
    case emergencyStop = "emergency_stop"
}

public enum Access: Equatable, Sendable {
    case granted(remaining: Double)
    case denied(DenyReason)
}

/// In-memory grants of the broker. Starts with none, so every process start is locked.
/// A grant covers a set of entry ids (or all) until it expires; checks never extend it.
/// When an entry stops being covered (lock or expiry), watchers of in-flight work fire.
public final class GrantController: @unchecked Sendable {
    public static let maximumDuration: Double = 3_600

    public struct Grant: Sendable, Equatable {
        public let id: String
        public let source: String
        /// nil = all entries
        public let entries: Set<String>?
        public let expiresAt: Double

        func covers(_ entry: String) -> Bool { entries?.contains(entry) ?? true }
    }

    private struct Watcher {
        let entry: String
        let onRevoke: @Sendable (DenyReason) -> Void
    }

    private let clock: MonotonicClock
    private let mutex = NSLock()
    private var grants: [String: Grant] = [:]
    /// Why the last grant covering an entry ended; "*" for grants over all entries.
    private var endReasons: [String: DenyReason] = [:]
    private var watchers: [UInt64: Watcher] = [:]
    private var counter: UInt64 = 0

    public init(clock: MonotonicClock) {
        self.clock = clock
    }

    /// Opens a grant for `duration` seconds (capped at 60 minutes). nil for an invalid duration.
    @discardableResult
    public func grant(entries: Set<String>?, duration: Double, source: String) -> Grant? {
        guard duration.isFinite, duration > 0 else { return nil }
        return mutex.withLock {
            counter += 1
            let grant = Grant(
                id: "g\(counter)", source: source, entries: entries,
                expiresAt: clock.now() + min(duration, Self.maximumDuration)
            )
            grants[grant.id] = grant
            return grant
        }
    }

    /// Ends every grant; running work and later checks report `reason`.
    public func lock(reason: DenyReason = .locked) {
        let fired = mutex.withLock { () -> [Watcher] in
            grants.removeAll()
            endReasons = ["*": reason]
            let all = Array(watchers.values)
            watchers.removeAll()
            return all
        }
        fired.forEach { $0.onRevoke(reason) }
    }

    public func access(_ entry: String) -> Access {
        let (result, fired) = mutex.withLock { () -> (Access, [(Watcher, DenyReason)]) in
            let fired = expireLocked()
            let now = clock.now()
            let remaining = grants.values.filter { $0.covers(entry) }.map { $0.expiresAt - now }.max()
            if let remaining { return (.granted(remaining: remaining), fired) }
            return (.denied(reasonLocked(entry)), fired)
        }
        fired.forEach { $0.0.onRevoke($0.1) }
        return result
    }

    /// Called periodically so expiry cancels in-flight work on time.
    public func tick() {
        let fired = mutex.withLock { expireLocked() }
        fired.forEach { $0.0.onRevoke($0.1) }
    }

    public func active() -> [(grant: Grant, remaining: Double)] {
        let (list, fired) = mutex.withLock { () -> ([(grant: Grant, remaining: Double)], [(Watcher, DenyReason)]) in
            let fired = expireLocked()
            let now = clock.now()
            let list = grants.values.sorted { $0.id < $1.id }.map { (grant: $0, remaining: $0.expiresAt - now) }
            return (list, fired)
        }
        fired.forEach { $0.0.onRevoke($0.1) }
        return list
    }

    /// Registers `onRevoke` for work on `entry`. If the entry is not covered right now,
    /// `onRevoke` runs immediately and nil is returned.
    public func watch(entry: String, onRevoke: @escaping @Sendable (DenyReason) -> Void) -> UInt64? {
        let (token, reason) = mutex.withLock { () -> (UInt64?, DenyReason) in
            let now = clock.now()
            guard grants.values.contains(where: { $0.covers(entry) && $0.expiresAt > now }) else {
                return (nil, reasonLocked(entry))
            }
            counter += 1
            watchers[counter] = Watcher(entry: entry, onRevoke: onRevoke)
            return (counter, .locked)
        }
        if token == nil { onRevoke(reason) }
        return token
    }

    public func unwatch(_ token: UInt64) {
        mutex.withLock { _ = watchers.removeValue(forKey: token) }
    }

    // MARK: locked helpers (call with mutex held)

    private func reasonLocked(_ entry: String) -> DenyReason {
        endReasons[entry] ?? endReasons["*"] ?? .locked
    }

    private func expireLocked() -> [(Watcher, DenyReason)] {
        let now = clock.now()
        let ended = grants.values.filter { $0.expiresAt <= now }
        guard !ended.isEmpty else { return [] }
        for grant in ended {
            grants.removeValue(forKey: grant.id)
            if let entries = grant.entries {
                entries.forEach { endReasons[$0] = .expired }
            } else {
                endReasons = ["*": .expired]
            }
        }
        var fired: [(Watcher, DenyReason)] = []
        for (token, watcher) in watchers where !grants.values.contains(where: { $0.covers(watcher.entry) }) {
            watchers.removeValue(forKey: token)
            fired.append((watcher, reasonLocked(watcher.entry)))
        }
        return fired
    }
}

public enum GrantedOutcome<T: Sendable>: Sendable {
    case completed(T)
    case denied(DenyReason)
}

extension GrantController {
    /// Runs `work` for `entry` only while granted. Cancels it when the entry stops being covered
    /// and never delivers a result that finished after that.
    public func run<T: Sendable>(entry: String, _ work: @escaping @Sendable () async -> T) async -> GrantedOutcome<T> {
        if case .denied(let reason) = access(entry) { return .denied(reason) }
        var token: UInt64?
        let outcome = await withCheckedContinuation { (continuation: CheckedContinuation<GrantedOutcome<T>, Never>) in
            let first = FirstOutcome(continuation)
            let task = Task {
                let result = await work()
                switch self.access(entry) {
                case .granted: first.deliver(.completed(result))
                case .denied(let reason): first.deliver(.denied(reason))
                }
            }
            token = watch(entry: entry) { reason in
                task.cancel()
                first.deliver(.denied(reason))
            }
        }
        if let token { unwatch(token) }
        return outcome
    }
}

/// Resumes the continuation with whichever outcome arrives first.
private final class FirstOutcome<T: Sendable>: @unchecked Sendable {
    private let mutex = NSLock()
    private var continuation: CheckedContinuation<GrantedOutcome<T>, Never>?

    init(_ continuation: CheckedContinuation<GrantedOutcome<T>, Never>) {
        self.continuation = continuation
    }

    func deliver(_ outcome: GrantedOutcome<T>) {
        let pending = mutex.withLock { () -> CheckedContinuation<GrantedOutcome<T>, Never>? in
            defer { continuation = nil }
            return continuation
        }
        pending?.resume(returning: outcome)
    }
}
