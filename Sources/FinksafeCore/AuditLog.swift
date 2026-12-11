import Crypto
import Foundation

/// Append-only audit log. Each line is `<hex HMAC-SHA256> <canonical JSON>`; the HMAC covers the
/// previous line's HMAC and this line's JSON, keyed with a secret from the vault. Editing, inserting
/// or deleting a line breaks the chain from there on. Records never contain bodies, queries or secrets.
public final class AuditLog: @unchecked Sendable {
    public enum Integrity: String, Sendable { case ok, broken, unknown }

    public struct Page: Sendable {
        public let records: [JSON]
        public let total: Int
        public let agents: [String]
        public let integrity: Integrity
        public let brokenAt: Int?
    }

    private let file: URL
    private let key: @Sendable () -> SymmetricKey?
    private let mutex = NSLock()
    private var lastMAC = ""
    private var nextSeq = 1
    private let formatter: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    /// `key` returns the HMAC key from the vault (nil while the vault is unreadable).
    public init(file: URL, key: @escaping @Sendable () -> SymmetricKey?) {
        self.file = file
        self.key = key
        let lines = readLines()
        if let last = lines.last {
            lastMAC = last.mac
            nextSeq = (last.record["seq"].flatMap { if case .number(let n) = $0 { Int(n) } else { nil } } ?? lines.count) + 1
        }
    }

    public func append(actor: JSON, action: String, entry: (id: String, name: String)?, detail: String?, result: String, durationMs: Int?) {
        mutex.withLock {
            var record: [String: JSON] = [
                "seq": .number(Double(nextSeq)), "time": .string(formatter.string(from: Date())),
                "actor": actor, "action": .string(action), "result": .string(result),
                "entry": entry.map { .object(["id": .string($0.id), "name": .string($0.name)]) } ?? .null,
                "detail": detail.map { .string($0) } ?? .null,
                "duration_ms": durationMs.map { .number(Double($0)) } ?? .null,
            ]
            record["seq"] = .number(Double(nextSeq))
            let text = String(decoding: JSON.object(record).data(), as: UTF8.self)
            let mac = key().map { Self.mac(previous: lastMAC, text: text, key: $0) } ?? "-"
            write("\(mac) \(text)\n")
            lastMAC = mac
            nextSeq += 1
        }
    }

    /// Newest first. Verifies the whole file on every call.
    public func page(limit: Int, beforeSeq: Int?, entry: String?, agent: String?, actions: Set<String>? = nil) -> Page {
        mutex.withLock {
            let lines = readLines()
            var integrity: Integrity = .ok
            var brokenAt: Int?
            if let key = key() {
                var previous = ""
                var expectedSeq: Int?
                for line in lines {
                    let seq = line.record["seq"].flatMap { if case .number(let n) = $0 { Int(n) } else { nil } }
                    let chained = line.mac == Self.mac(previous: previous, text: line.text, key: key)
                    let continuous = expectedSeq == nil || seq == expectedSeq
                    if !chained || !continuous || seq == nil {
                        integrity = .broken
                        brokenAt = seq ?? -1
                        break
                    }
                    previous = line.mac
                    expectedSeq = (seq ?? 0) + 1
                }
            } else {
                integrity = .unknown
            }

            let agents = Set(lines.compactMap { line -> String? in
                guard case .string("agent")? = line.record["actor"]?["kind"], case .string(let name)? = line.record["actor"]?["name"] else { return nil }
                return name
            })
            let filtered = lines.reversed().map(\.record).filter { record in
                if let beforeSeq, case .number(let seq)? = record["seq"], Int(seq) >= beforeSeq { return false }
                if let entry, record["entry"]?["id"] != .string(entry) { return false }
                if let agent, record["actor"]?["name"] != .string(agent) { return false }
                if let actions, !actions.contains(record["action"]?.text ?? "") { return false }
                return true
            }
            return Page(
                records: Array(filtered.prefix(max(1, min(limit, 1000)))), total: lines.count,
                agents: agents.sorted(), integrity: integrity, brokenAt: brokenAt
            )
        }
    }

    // MARK: file

    private struct Line {
        let mac: String
        let text: String
        let record: JSON
    }

    private func readLines() -> [Line] {
        guard let data = try? Data(contentsOf: file) else { return [] }
        return String(decoding: data, as: UTF8.self).split(separator: "\n").map { raw in
            let parts = raw.split(separator: " ", maxSplits: 1)
            let text = parts.count > 1 ? String(parts[1]) : ""
            return Line(mac: String(parts.first ?? ""), text: text, record: JSON(data: Data(text.utf8)) ?? .null)
        }
    }

    private func write(_ line: String) {
        let manager = FileManager.default
        if !manager.fileExists(atPath: file.path) {
            try? manager.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            manager.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        guard let handle = try? FileHandle(forWritingTo: file) else { return }
        defer { try? handle.close() }
        _ = try? handle.seekToEnd()
        try? handle.write(contentsOf: Data(line.utf8))
    }

    static func mac(previous: String, text: String, key: SymmetricKey) -> String {
        HMAC<SHA256>.authenticationCode(for: Data((previous + "\n" + text).utf8), using: key).map { String(format: "%02x", $0) }.joined()
    }
}
