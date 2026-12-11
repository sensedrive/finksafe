import Foundation

#if canImport(Network)
import Network

public typealias LoopbackListener = NWListener
public typealias LoopbackConnection = NWConnection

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

#else
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// POSIX stand-in for the part of NWListener the broker uses: TCP on 127.0.0.1, accepts on a dispatch queue.
public final class LoopbackListener: @unchecked Sendable {
    public var newConnectionHandler: ((LoopbackConnection) -> Void)?
    let port: UInt16
    private let mutex = NSLock()
    private var source: DispatchSourceRead?

    init(port: UInt16) { self.port = port }

    /// Binds and listens; false when the port is taken.
    func start(queue: DispatchQueue) -> Bool {
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue) | Int32(SOCK_CLOEXEC.rawValue), 0)
        guard fd >= 0 else { return false }
        // Linux SO_REUSEADDR only allows binding over TIME_WAIT, never a second listener.
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(0x7f00_0001).bigEndian)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0, listen(fd, 128) == 0, fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0 else {
            close(fd)
            return false
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        // Strong capture: like NWListener, a started listener lives until cancelled.
        source.setEventHandler(handler: {
            while true {
                let client = accept(fd, nil, nil)
                guard client >= 0 else { return }
                guard fcntl(client, F_SETFD, FD_CLOEXEC) == 0, fcntl(client, F_SETFL, fcntl(client, F_GETFL) | O_NONBLOCK) == 0 else {
                    close(client)
                    continue
                }
                let connection = LoopbackConnection(fd: client)
                if let handler = self.newConnectionHandler { handler(connection) } else { connection.cancel() }
            }
        })
        source.setCancelHandler { close(fd) }
        mutex.withLock { self.source = source }
        source.resume()
        return true
    }

    public func cancel() { mutex.withLock { source }?.cancel() }
}

/// POSIX stand-in for the part of NWConnection the broker uses. Every callback runs on the queue given to `start`;
/// internal state is confined to that queue.
public final class LoopbackConnection: @unchecked Sendable {
    public enum SendCompletion { case contentProcessed((Error?) -> Void) }
    public struct ContentContext {}

    /// A send that has not drained after this long closes the connection.
    static let sendTimeout: TimeInterval = 60

    private let fd: Int32
    private var queue: DispatchQueue!
    private var reader: DispatchSourceRead?
    private var readerSuspended = true
    private var receiving: (maximum: Int, completion: (Data?, ContentContext?, Bool, Error?) -> Void)?
    private var writer: DispatchSourceWrite?
    private var writerSuspended = true
    private var outgoing: [(data: Data, completion: (Error?) -> Void)] = []
    private var openSources = 0
    private var cancelled = false

    init(fd: Int32) { self.fd = fd }

    public func start(queue: DispatchQueue) { self.queue = queue }

    public func receive(minimumIncompleteLength: Int, maximumLength: Int,
                        completion: @escaping (Data?, ContentContext?, Bool, Error?) -> Void) {
        queue.async { [self] in
            guard !cancelled else { return }
            receiving = (max(1, maximumLength), completion)
            if reader == nil {
                let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                source.setEventHandler { [weak self] in self?.readable() }
                source.setCancelHandler { [self] in sourceGone() }
                openSources += 1
                reader = source
            }
            if readerSuspended {
                readerSuspended = false
                reader?.resume()
            }
        }
    }

    private func readable() {
        guard let (maximum, completion) = receiving else { return pauseReader() }
        var buffer = [UInt8](repeating: 0, count: maximum)
        let count = recv(fd, &buffer, maximum, Int32(MSG_DONTWAIT))
        if count < 0, [EAGAIN, EWOULDBLOCK, EINTR].contains(errno) { return }
        let failure = count < 0 ? POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) : nil
        receiving = nil
        pauseReader()
        if count > 0 {
            completion(Data(buffer[0..<count]), nil, false, nil)
        } else {
            completion(nil, nil, true, failure)
        }
    }

    private func pauseReader() {
        guard !readerSuspended, !cancelled else { return }
        readerSuspended = true
        reader?.suspend()
    }

    public func send(content: Data?, completion: SendCompletion) {
        guard case .contentProcessed(let done) = completion else { return }
        queue.async { [self] in
            guard !cancelled else { return done(POSIXError(.ECANCELED)) }
            outgoing.append((content ?? Data(), done))
            let pending = outgoing.count
            queue.asyncAfter(deadline: .now() + Self.sendTimeout) { [weak self] in
                guard let self, !self.cancelled, self.outgoing.count >= pending else { return }
                logLine("finksafe-broker", "send timed out, closing connection")
                self.teardown()
            }
            flush()
        }
    }

    private func flush() {
        while let first = outgoing.first {
            if !first.data.isEmpty {
                let written = first.data.withUnsafeBytes { socketSend(fd, $0.baseAddress, $0.count) }
                if written < 0 {
                    if [EAGAIN, EWOULDBLOCK, EINTR].contains(errno) { return waitWritable() }
                    let failure = POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    let callbacks = outgoing.map(\.completion)
                    outgoing.removeAll()
                    callbacks.forEach { $0(failure) }
                    return
                }
                outgoing[0].data = first.data.dropFirst(written)
                if !outgoing[0].data.isEmpty { continue }
            }
            outgoing.removeFirst()
            first.completion(nil)
        }
        if !writerSuspended {
            writerSuspended = true
            writer?.suspend()
        }
    }

    private func waitWritable() {
        if writer == nil {
            let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
            source.setEventHandler { [weak self] in self?.flush() }
            source.setCancelHandler { [self] in sourceGone() }
            openSources += 1
            writer = source
        }
        if writerSuspended {
            writerSuspended = false
            writer?.resume()
        }
    }

    public func cancel() {
        queue.async { [self] in teardown() }
    }

    private func teardown() {
        guard !cancelled else { return }
        cancelled = true
        receiving = nil
        let callbacks = outgoing.map(\.completion)
        outgoing.removeAll()
        // A suspended source never runs its cancel handler: resume before cancelling.
        if let reader {
            if readerSuspended { reader.resume() }
            reader.cancel()
        }
        if let writer {
            if writerSuspended { writer.resume() }
            writer.cancel()
        }
        readerSuspended = false
        writerSuspended = false
        if openSources == 0 { close(fd) }
        callbacks.forEach { $0(POSIXError(.ECANCELED)) }
    }

    /// The descriptor may only be closed once every dispatch source on it is gone.
    private func sourceGone() {
        openSources -= 1
        if openSources == 0 { close(fd) }
    }

    deinit {
        if !cancelled && openSources == 0 { close(fd) }
    }
}

public enum Loopback {
    /// TCP listener on 127.0.0.1; binds in `start`.
    public static func listener(port: UInt16) throws -> LoopbackListener { LoopbackListener(port: port) }

    /// Binds, listens and starts accepting on `queue`; false when the port is in use.
    public static func start(_ listener: LoopbackListener, on queue: DispatchQueue, timeout: TimeInterval = 5) -> Bool {
        listener.start(queue: queue)
    }

    /// Waits for the peer to close first (so TIME_WAIT stays on the client side), then closes.
    public static func closeAfterPeer(_ connection: LoopbackConnection, on queue: DispatchQueue, timeout: TimeInterval = 3) {
        queue.asyncAfter(deadline: .now() + timeout) { connection.cancel() }
        func drain() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, complete, error in
                if complete || error != nil || data == nil { connection.cancel() } else { drain() }
            }
        }
        drain()
    }
}

/// Non-blocking send without SIGPIPE (file scope: inside LoopbackConnection `send` is the method).
private func socketSend(_ fd: Int32, _ pointer: UnsafeRawPointer?, _ count: Int) -> Int {
    send(fd, pointer, count, Int32(MSG_DONTWAIT) | Int32(MSG_NOSIGNAL))
}
#endif

public func logLine(_ component: String, _ message: String) {
    let stamp = ISO8601DateFormatter().string(from: Date())
    FileHandle.standardError.write(Data("\(stamp) \(component): \(message)\n".utf8))
}
