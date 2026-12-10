import Foundation

/// Launches the bundled finksafe-broker and talks to it over its private stdin/stdout pipe.
/// Nobody else holds this pipe, so only this app can grant, lock or set the password.
final class BrokerProcess: @unchecked Sendable {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let queue = DispatchQueue(label: "de.finksmart.finksafe.broker-control")
    private var buffer = Data()

    static var logURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/Finksafe/broker.log")
    }

    init(onExit: @escaping @Sendable () -> Void) throws {
        guard let executable = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("finksafe-broker") else {
            throw CocoaError(.fileNoSuchFile)
        }
        let logURL = Self.logURL
        try FileManager.default.createDirectory(at: logURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: logURL.path) {
            FileManager.default.createFile(atPath: logURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        let log = try FileHandle(forWritingTo: logURL)
        try log.seekToEnd()

        process.executableURL = executable
        process.arguments = []
        process.environment = ["PATH": "/usr/bin:/bin", "HOME": NSHomeDirectory()]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = log
        process.terminationHandler = { _ in onExit() }
    }

    /// Starts the broker and returns its ready event.
    func start() throws -> [String: Any] {
        try process.run()
        guard let ready = queue.sync(execute: { readMessage() }), ready["event"] as? String == "ready" else {
            process.terminate()
            throw CocoaError(.executableLoad)
        }
        return ready
    }

    func request(_ message: [String: Any]) async -> [String: Any]? {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.exchange(message)) }
        }
    }

    func terminate() {
        if process.isRunning { process.terminate() }
    }

    private func exchange(_ message: [String: Any]) -> [String: Any]? {
        guard var data = try? JSONSerialization.data(withJSONObject: message) else { return nil }
        data.append(0x0A)
        do {
            try input.fileHandleForWriting.write(contentsOf: data)
        } catch {
            return nil
        }
        return readMessage()
    }

    private func readMessage() -> [String: Any]? {
        while true {
            if let newline = buffer.firstIndex(of: 0x0A) {
                let line = Data(buffer[buffer.startIndex..<newline])
                buffer = Data(buffer[buffer.index(after: newline)...])
                return (try? JSONSerialization.jsonObject(with: line)) as? [String: Any]
            }
            // read(2) returns whatever is available; FileHandle.read(upToCount:) would wait for 4096 bytes.
            var chunk = [UInt8](repeating: 0, count: 4096)
            let count = Darwin.read(output.fileHandleForReading.fileDescriptor, &chunk, chunk.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return nil }
            buffer.append(contentsOf: chunk[..<count])
        }
    }
}
