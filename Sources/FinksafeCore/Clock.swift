import Foundation

/// Seconds on a clock that only moves forward.
public protocol MonotonicClock: Sendable {
    func now() -> Double
}

/// `CLOCK_MONOTONIC` on Darwin keeps counting while the Mac sleeps and ignores
/// wall-clock changes, so a grant window cannot be paused or stretched.
public struct SystemContinuousClock: MonotonicClock {
    public init() {}
    public func now() -> Double {
        Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }
}

/// Test clock that only moves when told to.
public final class ManualClock: MonotonicClock, @unchecked Sendable {
    private let mutex = NSLock()
    private var value: Double

    public init(start: Double = 1_000) { value = start }

    public func now() -> Double { mutex.withLock { value } }

    public func advance(by seconds: Double) { mutex.withLock { value += seconds } }
}
