import Foundation
import Network

public enum Loopback {
    /// TCP listener bound to 127.0.0.1 only.
    public static func listener(port: UInt16) throws -> NWListener {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
        parameters.allowLocalEndpointReuse = false
        return try NWListener(using: parameters)
    }

    /// Starts the listener and blocks until it is ready (true) or failed (false).
    public static func start(_ listener: NWListener, on queue: DispatchQueue, timeout: TimeInterval = 5) -> Bool {
        let ready = DispatchSemaphore(value: 0)
        let result = Result()
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready: result.set(true); ready.signal()
            case .failed, .waiting: result.set(false); ready.signal()
            default: break
            }
        }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + timeout) == .success else { return false }
        return result.value
    }

    /// Waits for the peer to close first (so TIME_WAIT stays on the client side), then closes.
    public static func closeAfterPeer(_ connection: NWConnection, on queue: DispatchQueue, timeout: TimeInterval = 3) {
        queue.asyncAfter(deadline: .now() + timeout) { connection.cancel() }
        func drain() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, complete, error in
                if complete || error != nil || data == nil { connection.cancel() } else { drain() }
            }
        }
        drain()
    }

    private final class Result: @unchecked Sendable {
        private let mutex = NSLock()
        private var stored = false
        func set(_ value: Bool) { mutex.withLock { stored = value } }
        var value: Bool { mutex.withLock { stored } }
    }
}

public func logLine(_ component: String, _ message: String) {
    let stamp = ISO8601DateFormatter().string(from: Date())
    FileHandle.standardError.write(Data("\(stamp) \(component): \(message)\n".utf8))
}
