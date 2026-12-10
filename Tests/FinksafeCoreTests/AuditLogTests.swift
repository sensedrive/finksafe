import CryptoKit
import FinksafeCore
import XCTest

final class AuditLogTests: XCTestCase {
    private var file: URL!
    private let key = SymmetricKey(size: .bits256)

    override func setUp() {
        file = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: file)
    }

    private func log() -> AuditLog {
        let key = self.key
        return AuditLog(file: file, key: { key })
    }

    private func fill(_ log: AuditLog) {
        let agent: JSON = .object(["kind": .string("agent"), "name": .string("Buzz"), "verified": .bool(true)])
        log.append(actor: agent, action: "request", entry: ("cms", "cms.example.ch"), detail: "GET /api/pages", result: "HTTP 200", durationMs: 12)
        log.append(actor: agent, action: "check_login", entry: ("hz", "Hetzner"), detail: nil, result: "success", durationMs: 30)
        log.append(actor: .object(["kind": .string("app"), "name": .string("Finksafe-App")]), action: "lock", entry: nil, detail: nil, result: "ok", durationMs: 0)
    }

    func testNewestFirstFiltersAndPaging() {
        let log = log()
        fill(log)
        let page = log.page(limit: 10, beforeSeq: nil, entry: nil, agent: nil)
        XCTAssertEqual(page.integrity, .ok)
        XCTAssertEqual(page.records.map { $0["seq"] }, [.number(3), .number(2), .number(1)])
        XCTAssertEqual(page.agents, ["Buzz"])
        XCTAssertEqual(log.page(limit: 10, beforeSeq: nil, entry: "cms", agent: nil).records.count, 1)
        XCTAssertEqual(log.page(limit: 10, beforeSeq: 3, entry: nil, agent: "Buzz").records.map { $0["seq"] }, [.number(2), .number(1)])
        XCTAssertEqual(log.page(limit: 1, beforeSeq: nil, entry: nil, agent: nil).records.count, 1)
    }

    func testChainContinuesAcrossRestarts() {
        fill(log())
        let reopened = log()
        reopened.append(actor: .object([:]), action: "lock", entry: nil, detail: nil, result: "ok", durationMs: nil)
        let page = reopened.page(limit: 10, beforeSeq: nil, entry: nil, agent: nil)
        XCTAssertEqual(page.integrity, .ok)
        XCTAssertEqual(page.total, 4)
    }

    func testDetectsEditedAndDeletedLines() throws {
        fill(log())
        let original = try String(contentsOf: file, encoding: .utf8)

        try original.replacingOccurrences(of: "HTTP 200", with: "HTTP 201").write(to: file, atomically: true, encoding: .utf8)
        var page = log().page(limit: 10, beforeSeq: nil, entry: nil, agent: nil)
        XCTAssertEqual(page.integrity, .broken)
        XCTAssertEqual(page.brokenAt, 1)

        let lines = original.split(separator: "\n")
        try (lines[0] + "\n" + lines[2] + "\n").write(to: file, atomically: true, encoding: .utf8)
        page = log().page(limit: 10, beforeSeq: nil, entry: nil, agent: nil)
        XCTAssertEqual(page.integrity, .broken)
        XCTAssertEqual(page.brokenAt, 3)
    }

    func testWithoutKeyIntegrityIsUnknown() {
        let log = AuditLog(file: file, key: { nil })
        log.append(actor: .object([:]), action: "lock", entry: nil, detail: nil, result: "ok", durationMs: nil)
        XCTAssertEqual(log.page(limit: 10, beforeSeq: nil, entry: nil, agent: nil).integrity, .unknown)
    }
}
