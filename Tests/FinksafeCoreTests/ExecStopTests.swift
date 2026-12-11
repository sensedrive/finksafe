#if os(macOS) || os(Linux)
import FinksafeCore
import XCTest

/// Not-Aus for commands (#14, ADR 0009/0006): a running command ends with its whole process group at once, and open or
/// once-approved commands are discarded.
final class ExecStopTests: XCTestCase {
    lazy var plugin = try! PluginLoader.parse(Data(ExecPlannerTests.pluginJSON.utf8), file: "db.json")
    lazy var entry = VaultEntry(id: "db", name: "DB", plugin: "db", values: ["host": "db.local", "password": "pw-1234567890"],
                                passkeys: [:], created: Date())

    func testStopAllKillsRunningCommandAndItsGroup() async throws {
        let marker = FileManager.default.temporaryDirectory.appendingPathComponent("finksafe-stop-test-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: marker) }
        let running = RunningCommands()
        // TERM is ignored by the whole group, the background child writes a marker if it survives.
        let spec = CommandSpec(argv: ["/bin/sh", "-c", #"trap '' TERM; (sleep 3; echo late > "$1") & sleep 300"#, "sh", marker])
        let started = Date()
        let task = Task { [entry, plugin] in
            try await running.track { stop in
                try await CommandRunner.run(spec, entry: entry, plugin: plugin, input: nil, timeout: 600, stop: stop)
            }
        }
        // Wait until the command really runs.
        for _ in 0..<100 where running.count == 0 { try await Task.sleep(nanoseconds: 20_000_000) }
        try await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(running.stopAll(), 1)
        do {
            _ = try await task.value
            XCTFail("a stopped command delivers no result")
        } catch let error as ExecError {
            XCTAssertEqual(error.code, ExecError.stopped.code)
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
        XCTAssertEqual(running.count, 0)
        try await Task.sleep(nanoseconds: 3_500_000_000)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
    }

    func testStoppedTokenNeverSpawns() async throws {
        let stop = CommandStop()
        stop.stop()
        do {
            _ = try await CommandRunner.run(CommandSpec(argv: ["/bin/echo", "hi"]), entry: entry, plugin: plugin, input: nil, timeout: 5, stop: stop)
            XCTFail("must not run")
        } catch let error as ExecError {
            XCTAssertEqual(error.code, ExecError.stopped.code)
        }
    }

    func testUnstoppedCommandStillCompletes() async throws {
        let running = RunningCommands()
        let result = try await running.track { stop in
            try await CommandRunner.run(CommandSpec(argv: ["/bin/echo", "hi"]), entry: entry, plugin: plugin, input: nil, timeout: 5, stop: stop)
        }
        XCTAssertEqual(result.stdout, "hi\n")
        XCTAssertEqual(running.count, 0)
        XCTAssertEqual(running.stopAll(), 0)
    }

    func testDiscardAllDropsOpenAndApprovedPlans() {
        let plans = CommandPlans()
        let plan = PlannedCommand(entryID: "db", spec: CommandSpec(argv: ["/bin/echo"]), input: nil, timeout: 5)
        plans.put("open", plan)
        plans.put("approved", plan)
        XCTAssertEqual(plans.discardAll(), 2)
        XCTAssertNil(plans.peek("open"))
        XCTAssertNil(plans.take("approved"))
        plans.put("later", plan)
        XCTAssertNotNil(plans.take("later"))
    }
}
#endif
