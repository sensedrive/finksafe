import Foundation

/// Pending Fernfreigabe requests, their WebAuthn challenges, the passkey enrollment token,
/// the iPhone pairing token and per-device call challenges.
/// In memory only: a broker restart forgets everything.
public final class ApprovalDesk: @unchecked Sendable {
    public static let requestLifetime: Double = 300
    public static let enrollmentLifetime: Double = 600
    public static let pairingLifetime: Double = 600
    public static let deviceChallengeLifetime: Double = 120
    public static let maxDeviceChallenges = 5
    public static let maxPending = 3
    /// How long resolved and expired requests stay readable.
    static let retention: Double = 600

    public enum State: String, Sendable { case pending, approved, denied, expired }

    public struct Request: Sendable, Equatable {
        public let id: String
        public let entries: [String]   // sorted, unique, non-empty
        public let seconds: Double     // 60...3600; 0 for command requests
        public let reason: String      // ≤200 chars, control chars removed
        public let agent: JSON
        public let createdAt: Double
        public let expiresAt: Double
        public internal(set) var state: State
        /// Command requests (ADR 0006): what will run, for display; nil for access requests.
        public let command: JSON?
        /// Set on approval of a command request: keep the command on the entry.
        public internal(set) var remember = false

        public var isCommand: Bool { command != nil }
    }

    private struct Enrollment {
        let token: String
        let expiresAt: Double
        var challenge: String?
    }

    private struct Expiring {
        let value: String
        let expiresAt: Double
    }

    private let clock: MonotonicClock
    private let mutex = NSLock()
    private var requests: [String: Request] = [:]
    private var order: [String] = []                 // ids, oldest first
    private var challenges: [String: String] = [:]
    private var endedAt: [String: Double] = [:]      // resolution or expiry time
    private var unreported: [Request] = []           // expired but not yet returned by tick()
    private var enrollment: Enrollment?
    private var pairing: Expiring?
    private var deviceChallenges: [String: [Expiring]] = [:]   // device id → open challenges, oldest first

    public init(clock: MonotonicClock) {
        self.clock = clock
    }

    /// nil when `maxPending` pending requests exist or input invalid (no entries, seconds outside 60...3600).
    public func open(entries: [String], seconds: Double, reason: String, agent: JSON) -> Request? {
        let ids = Array(Set(entries)).sorted()
        guard !ids.isEmpty, !ids.contains(""), (60...3_600).contains(seconds) else { return nil }
        return insert(entries: ids, seconds: seconds, reason: reason, agent: agent, command: nil)
    }

    /// Command request for one entry; nil when `maxPending` pending requests exist.
    public func openCommand(entry: String, command: JSON, reason: String, agent: JSON) -> Request? {
        guard !entry.isEmpty else { return nil }
        return insert(entries: [entry], seconds: 0, reason: reason, agent: agent, command: command)
    }

    private func insert(entries ids: [String], seconds: Double, reason: String, agent: JSON, command: JSON?) -> Request? {
        let cleaned = String(String.UnicodeScalarView(reason.unicodeScalars.filter { $0.properties.generalCategory != .control }))
        let text = String(cleaned.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200))
        return mutex.withLock {
            let now = clock.now()
            expireLocked(now: now)
            guard requests.values.filter({ $0.state == .pending }).count < Self.maxPending else { return nil }
            let request = Request(
                id: SecureRandom.token(), entries: ids, seconds: seconds, reason: text, agent: agent,
                createdAt: now, expiresAt: now + Self.requestLifetime, state: .pending, command: command
            )
            requests[request.id] = request
            order.append(request.id)
            return request
        }
    }

    /// Any state; expires lazily. nil for unknown or dropped ids.
    public func request(_ id: String) -> Request? {
        mutex.withLock {
            expireLocked(now: clock.now())
            return requests[id]
        }
    }

    /// Pending requests, oldest first.
    public func pending() -> [Request] {
        mutex.withLock {
            expireLocked(now: clock.now())
            return order.compactMap { requests[$0] }.filter { $0.state == .pending }
        }
    }

    /// Fresh challenge for a pending request; replaces the previous one.
    public func newChallenge(for id: String) -> String? {
        mutex.withLock {
            expireLocked(now: clock.now())
            guard requests[id]?.state == .pending else { return nil }
            let challenge = WebAuthn.randomChallenge()
            challenges[id] = challenge
            return challenge
        }
    }

    /// Returns and clears the challenge (single use).
    public func takeChallenge(for id: String) -> String? {
        mutex.withLock {
            expireLocked(now: clock.now())
            return challenges.removeValue(forKey: id)
        }
    }

    /// pending → approved/denied. Returns the updated request, nil if not pending (already resolved or expired).
    /// `remember` only matters for command requests.
    public func resolve(_ id: String, as state: State, remember: Bool = false) -> Request? {
        guard state == .approved || state == .denied else { return nil }
        return mutex.withLock {
            let now = clock.now()
            expireLocked(now: now)
            guard var request = requests[id], request.state == .pending else { return nil }
            request.state = state
            request.remember = state == .approved && remember && request.isCommand
            requests[id] = request
            endedAt[id] = now
            challenges[id] = nil
            return request
        }
    }

    /// Returns once the request is no longer pending or after `timeout` seconds (real time, polling ≤ 200 ms).
    /// nil = unknown id.
    public func wait(_ id: String, timeout: Double) async -> State? {
        let deadline = ContinuousClock.now + .milliseconds(Int64(max(0, timeout) * 1_000))
        while true {
            guard let state = request(id)?.state else { return nil }
            let remaining = deadline - ContinuousClock.now
            if state != .pending || remaining <= .zero || Task.isCancelled { return state }
            try? await Task.sleep(for: min(remaining, .milliseconds(200)))
        }
    }

    /// Marks overdue requests expired; returns every expiry not reported before (for the audit log),
    /// including ones noticed lazily by other calls.
    public func tick() -> [Request] {
        mutex.withLock {
            expireLocked(now: clock.now())
            defer { unreported = [] }
            return unreported
        }
    }

    // MARK: enrollment (one token at a time)

    /// Opens a new enrollment token, replacing the old one.
    public func openEnrollment() -> (token: String, expiresIn: Double) {
        let token = SecureRandom.token()
        mutex.withLock {
            enrollment = Enrollment(token: token, expiresAt: clock.now() + Self.enrollmentLifetime, challenge: nil)
        }
        return (token, Self.enrollmentLifetime)
    }

    /// Valid token → fresh challenge (stored).
    public func enrollmentChallenge(_ token: String) -> String? {
        mutex.withLock {
            guard validEnrollmentLocked(token) else { return nil }
            let challenge = WebAuthn.randomChallenge()
            enrollment?.challenge = challenge
            return challenge
        }
    }

    /// Valid token → stored challenge; the token is consumed. nil without a token match or challenge.
    public func finishEnrollment(_ token: String) -> String? {
        mutex.withLock {
            guard validEnrollmentLocked(token), let challenge = enrollment?.challenge else { return nil }
            enrollment = nil
            return challenge
        }
    }

    // MARK: iPhone pairing (one token at a time)

    /// Opens a new pairing token, replacing the old one.
    public func openPairing() -> (token: String, expiresIn: Double) {
        let token = SecureRandom.token()
        mutex.withLock {
            pairing = Expiring(value: token, expiresAt: clock.now() + Self.pairingLifetime)
        }
        return (token, Self.pairingLifetime)
    }

    /// Valid token → true and consumed.
    public func consumePairing(_ token: String) -> Bool {
        mutex.withLock {
            guard let current = pairing else { return false }
            guard clock.now() < current.expiresAt else {
                pairing = nil
                return false
            }
            guard Self.constantTimeEqual(current.value, token) else { return false }
            pairing = nil
            return true
        }
    }

    // MARK: device call challenges

    /// Fresh single-use challenge for a device; at most `maxDeviceChallenges` open, the oldest is dropped.
    public func deviceChallenge(for device: String) -> String {
        let challenge = WebAuthn.randomChallenge()
        mutex.withLock {
            let now = clock.now()
            var open = deviceChallenges[device, default: []].filter { now < $0.expiresAt }
            open.append(Expiring(value: challenge, expiresAt: now + Self.deviceChallengeLifetime))
            deviceChallenges[device] = Array(open.suffix(Self.maxDeviceChallenges))
        }
        return challenge
    }

    /// Valid open challenge of this device → true and consumed.
    public func takeDeviceChallenge(_ challenge: String, device: String) -> Bool {
        mutex.withLock {
            let now = clock.now()
            var open = deviceChallenges[device, default: []].filter { now < $0.expiresAt }
            let index = open.firstIndex { Self.constantTimeEqual($0.value, challenge) }
            if let index { open.remove(at: index) }
            deviceChallenges[device] = open.isEmpty ? nil : open
            return index != nil
        }
    }

    // MARK: locked helpers (call with mutex held)

    private func validEnrollmentLocked(_ token: String) -> Bool {
        guard let current = enrollment else { return false }
        guard clock.now() < current.expiresAt else {
            enrollment = nil
            return false
        }
        return Self.constantTimeEqual(current.token, token)
    }

    /// Expires overdue pending requests and drops ended ones past retention.
    private func expireLocked(now: Double) {
        for id in order {
            guard var request = requests[id], request.state == .pending, now >= request.expiresAt else { continue }
            request.state = .expired
            requests[id] = request
            endedAt[id] = now
            challenges[id] = nil
            unreported.append(request)
        }
        let dropped = Set(endedAt.filter { now - $0.value >= Self.retention }.keys)
        guard !dropped.isEmpty else { return }
        for id in dropped {
            requests[id] = nil
            endedAt[id] = nil
            challenges[id] = nil
        }
        order.removeAll { dropped.contains($0) }
    }

    private static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count else { return false }
        return zip(x, y).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }
}
