import Foundation

/// Seconds on a clock that only moves forward.
public protocol MonotonicClock: Sendable {
    func now() -> Double
}

/// `CLOCK_MONOTONIC` on Darwin (`CLOCK_BOOTTIME` on Linux) keeps counting while the machine sleeps and ignores
/// wall-clock changes, so a grant window cannot be paused or stretched.
public struct SystemContinuousClock: MonotonicClock {
    public init() {}
    public func now() -> Double {
        #if os(Linux)
        var spec = timespec()
        clock_gettime(CLOCK_BOOTTIME, &spec)
        return Double(spec.tv_sec) + Double(spec.tv_nsec) / 1_000_000_000
        #else
        Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
        #endif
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
