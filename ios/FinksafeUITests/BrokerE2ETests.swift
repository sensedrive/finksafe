import XCTest

/// Runs against a live e2e broker, like a user would: pairs, approves a request in the app, then denies and approves
/// requests from their push notifications, then triggers the Not-Aus and lifts it with Face ID. Driven from the host,
/// which starts the broker, opens the requests, sends the simulated pushes and matches Face ID (`xcrun simctl spawn booted notifyutil -p com.apple.BiometricKit_Sim.pearl.match`):
/// `TEST_RUNNER_FINKSAFE_PAIR_URL='finksafe://pair?…' TEST_RUNNER_FINKSAFE_E2E_DIR=/tmp/dir xcodebuild test …`
/// The test asks for a push by writing `<dir>/push-wanted` (content: deny|approve); the host removes it once pushed.
final class BrokerE2ETests: XCTestCase {
    private let env = ProcessInfo.processInfo.environment
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    override func setUp() {
        continueAfterFailure = false
    }

    func test1PairAndApprove() throws {
        guard let link = env["FINKSAFE_PAIR_URL"].flatMap(URL.init(string:)) else {
            throw XCTSkip("FINKSAFE_PAIR_URL fehlt: läuft nur gegen einen e2e-Broker")
        }
        let app = XCUIApplication()
        app.launch()
        app.open(link)
        allowSystemPrompts(for: 3)

        let pair = app.buttons["Koppeln"]
        XCTAssertTrue(pair.waitForExistence(timeout: 15), "Kopplungsbildschirm fehlt")
        shot("e2e-1-pair-confirm")
        pair.tap()

        let connected = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Verbunden mit'")).firstMatch
        XCTAssertTrue(waitAllowingPrompts(for: connected, timeout: 60), "nicht gekoppelt")
        shot("e2e-2-home")

        let approve = app.buttons["Mit Face ID freigeben"].firstMatch
        XCTAssertTrue(waitAllowingPrompts(for: approve, timeout: 120), "keine Anfrage erschienen")
        shot("e2e-3-request")
        approve.tap()

        let gone = expectation(for: NSPredicate(format: "exists == false"), evaluatedWith: approve)
        allowSystemPrompts(for: 2)
        wait(for: [gone], timeout: 60)
        XCTAssertTrue(app.staticTexts["Laufende Freigaben"].waitForExistence(timeout: 5))
        sleep(1)
        shot("e2e-4-approved")
    }

    func test2NotificationActions() throws {
        guard env["FINKSAFE_PAIR_URL"] != nil, env["FINKSAFE_E2E_DIR"] != nil else {
            throw XCTSkip("FINKSAFE_PAIR_URL/FINKSAFE_E2E_DIR fehlen: läuft nur gegen einen e2e-Broker")
        }
        let app = XCUIApplication()
        app.launch()
        let connected = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Verbunden mit'")).firstMatch
        XCTAssertTrue(connected.waitForExistence(timeout: 20), "nicht gekoppelt")

        // „Ablehnen“ from the notification: handled in the background, the app stays closed.
        XCUIDevice.shared.press(.home)
        try expandPushedNotification(for: "deny")
        shot("e2e-6-notification-actions")
        springboard.buttons["Ablehnen"].tap()
        sleep(3)
        XCTAssertNotEqual(app.state, .runningForeground)

        // „Freigeben“ opens the app on the request and starts Face ID.
        try expandPushedNotification(for: "approve")
        springboard.buttons["Freigeben"].tap()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        let sheet = app.navigationBars["Freigabe angefragt"]
        XCTAssertTrue(sheet.waitForExistence(timeout: 15), "Anfrage nicht geöffnet")
        shot("e2e-7-opened-from-notification")
        let closed = expectation(for: NSPredicate(format: "exists == false"), evaluatedWith: sheet)
        wait(for: [closed], timeout: 60)
        sleep(1)
        shot("e2e-8-approved-from-notification")
    }

    func test3EmergencyStopAndLift() throws {
        guard env["FINKSAFE_PAIR_URL"] != nil else {
            throw XCTSkip("FINKSAFE_PAIR_URL fehlt: läuft nur gegen einen e2e-Broker")
        }
        let app = XCUIApplication()
        app.launch()
        let connected = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Verbunden mit'")).firstMatch
        XCTAssertTrue(connected.waitForExistence(timeout: 20), "nicht gekoppelt")

        // Trigger: confirmation dialog, no Face ID.
        let button = app.buttons["notaus"]
        XCTAssertTrue(button.waitForExistence(timeout: 10), "Knopf „Not-Aus“ fehlt")
        shot("e2e-9-notaus-button")
        button.tap()
        let confirm = app.buttons["Not-Aus auslösen"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 5), "Bestätigung fehlt")
        shot("e2e-10-notaus-confirm")
        confirm.tap()

        let card = app.staticTexts["Not-Aus aktiv"]
        XCTAssertTrue(card.waitForExistence(timeout: 20), "Karte „Not-Aus aktiv“ fehlt")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'seit '")).firstMatch.exists,
                      "Zeit und Gerät fehlen")
        XCTAssertFalse(button.exists)
        sleep(1)
        shot("e2e-11-notaus-active")

        // Lift: Face ID right away (the host matches it), no dialog in between.
        let lift = app.buttons["notaus-aufheben"]
        XCTAssertTrue(lift.exists, "„Aufheben“ fehlt")
        lift.tap()
        let gone = expectation(for: NSPredicate(format: "exists == false"), evaluatedWith: card)
        allowSystemPrompts(for: 2)
        wait(for: [gone], timeout: 60)
        XCTAssertTrue(button.waitForExistence(timeout: 10), "Knopf „Not-Aus“ nicht zurück")
        sleep(1)
        shot("e2e-12-notaus-lifted")
    }

    /// Asks the host for a push, waits for the banner and long-presses it to show the actions.
    private func expandPushedNotification(for action: String) throws {
        let dir = URL(fileURLWithPath: env["FINKSAFE_E2E_DIR"]!)
        let wanted = dir.appendingPathComponent("push-wanted")
        try action.write(to: wanted, atomically: true, encoding: .utf8)
        let banner = springboard.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS 'Freigabe angefragt'")).firstMatch
        XCTAssertTrue(banner.waitForExistence(timeout: 30), "keine Mitteilung")
        banner.press(forDuration: 1.2)
        XCTAssertTrue(springboard.buttons["Freigeben"].waitForExistence(timeout: 5), "Aktionen fehlen")
    }

    /// Waits for `element`, accepting the Face ID and notification permission prompts on the way.
    private func waitAllowingPrompts(for element: XCUIElement, timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if element.exists { return true }
            allowSystemPrompts(for: 1)
        }
        return element.exists
    }

    private func allowSystemPrompts(for seconds: TimeInterval) {
        let deadline = Date().addingTimeInterval(seconds)
        repeat {
            for label in ["Öffnen", "Erlauben", "OK", "Open", "Allow"] {
                let button = springboard.buttons[label]
                if button.exists, button.isHittable { button.tap() }
            }
            Thread.sleep(forTimeInterval: 0.3)
        } while Date() < deadline
    }

    private func shot(_ name: String) {
        let screenshot = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
        if let dir = env["FINKSAFE_E2E_DIR"] {
            try? screenshot.pngRepresentation.write(to: URL(fileURLWithPath: dir).appendingPathComponent(name + ".png"))
        }
    }
}
