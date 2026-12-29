import XCTest

/// Run by scripts/test-ios.sh, which provides the server, the website and a
/// face for Face ID.
@MainActor
final class ObscuraUITests: XCTestCase {
    private let app = XCUIApplication()
    private let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private let master = "correct horse battery staple"
    private func setting(_ name: String) -> String { ProcessInfo.processInfo.environment[name]! }

    // Runs are slow, so each says as much as it can.
    override func setUp() async throws { continueAfterFailure = true }

    override func tearDown() async throws { picture("end") }

    private func picture(_ name: String) {
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        shot.name = name
        shot.lifetime = .keepAlways
        add(shot)
    }

    private func tap(_ element: XCUIElement, _ seconds: Double = 15, line: UInt = #line) {
        guard element.waitForExistence(timeout: seconds) else {
            let tree = XCTAttachment(string: app.debugDescription + safari.debugDescription + springboard.debugDescription)
            tree.name = "tree"
            tree.lifetime = .keepAlways
            add(tree)
            return XCTFail("no \(element)", line: line)
        }
        press(element)
    }

    /// Sheets drawn by other processes say they can't be tapped, but can.
    private func press(_ element: XCUIElement) {
        if element.isHittable { return element.tap() }
        element.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
    }

    private func type(_ text: String, into element: XCUIElement, line: UInt = #line) {
        tap(element, line: line)
        element.typeText(text)
    }

    /// Whichever turns up, of things iOS may or may not ask.
    private func tapIfShown(_ element: XCUIElement, _ seconds: Double = 5) {
        if element.waitForExistence(timeout: seconds) { press(element) }
    }

    /// Safari can show a page well before it takes taps on it.
    private func tap(_ element: XCUIElement, until worked: () -> Bool, line: UInt = #line) {
        guard element.waitForExistence(timeout: 20) else { return XCTFail("no \(element)", line: line) }
        for _ in 0..<8 {
            press(element)
            for _ in 0..<10 {
                if worked() { return }
                Thread.sleep(forTimeInterval: 0.5)
            }
        }
        picture("ignored")
        XCTFail("tapping \(element) did nothing", line: line)
    }

    /// iOS draws its sheets, and Obscura's inside them, from Safari or from its
    /// home screen's process.
    private func anywhere(_ words: [String]) -> XCUIElement? {
        for place in [safari, springboard] {
            for kind in [XCUIElement.ElementType.button, .staticText] {
                for word in words {
                    let found = place.descendants(matching: kind).matching(NSPredicate(format: "label BEGINSWITH %@", word)).firstMatch
                    if found.exists { return found }
                }
            }
        }
        return nil
    }

    /// Goes through iOS's own sheets, whose words change between versions,
    /// until `wanted` is there.
    private func through(_ words: [String], to wanted: String, line: UInt = #line) -> XCUIElement? {
        let end = Date(timeIntervalSinceNow: 45)
        while Date() < end {
            if let found = anywhere([wanted]) { return found }
            if let next = anywhere(words) {
                picture("sheet")
                press(next)
            }
            Thread.sleep(forTimeInterval: 2)
        }
        let tree = XCTAttachment(string: safari.debugDescription + springboard.debugDescription)
        tree.name = "tree"
        tree.lifetime = .keepAlways
        add(tree)
        picture("no \(wanted)")
        XCTFail("never got to \(wanted)", line: line)
        return nil
    }

    func testEverything() throws {
        app.launch()
        createAccount()
        addLogin()
        turnOnAutoFill()
        try passkeyInSafari()
        try passwordInSafari()
        lockAndUnlock()
    }

    private func createAccount() {
        tap(app.staticTexts["I have an invitation"])
        type(setting("SERVER"), into: app.textFields["Server"])
        type(setting("INVITE"), into: app.textFields["Invitation"])
        type(master, into: app.secureTextFields["Master password"])
        type(master + "\n", into: app.secureTextFields["Again"])
        tap(app.buttons["Create account"])
        XCTAssert(app.staticTexts["kit Secret key"].waitForExistence(timeout: 20))
        picture("1 kit")
        let saved = app.switches.firstMatch
        saved.switches.firstMatch.exists ? saved.switches.firstMatch.tap() : saved.tap()
        tap(app.buttons["Done"])
        XCTAssert(app.staticTexts["Nothing here yet"].waitForExistence(timeout: 10))
    }

    private func addLogin() {
        tap(app.buttons["Add"])
        type("Test site", into: app.textFields["Name"])
        type("me", into: app.textFields["Username"])
        type("hunter2-test", into: app.textFields["Password"])
        type(setting("SITE"), into: app.textFields["Add website"])
        app.swipeUp()
        type("JBSWY3DPEHPK3PXP", into: app.textFields["Add code"])
        tap(app.buttons["Save"])
        XCTAssert(app.staticTexts["code"].waitForExistence(timeout: 10))
        picture("2 item")
        tap(app.navigationBars.buttons.firstMatch)
        XCTAssert(app.staticTexts["Test site"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["status"].exists, "not synced")

        // One for an address without a port, which iOS suggests by its name.
        tap(app.buttons["Add"])
        type("Plain site", into: app.textFields["Name"])
        type("plain", into: app.textFields["Username"])
        type("hunter2-test", into: app.textFields["Password"])
        type("https://localhost", into: app.textFields["Add website"])
        tap(app.buttons["Save"])
        tap(app.navigationBars.buttons.firstMatch)
        XCTAssert(app.staticTexts["Plain site"].waitForExistence(timeout: 5))
        picture("3 home")
    }

    private func turnOnAutoFill() {
        tap(app.buttons["Settings"])
        tap(app.buttons["Turn on AutoFill"])
        let ask = springboard.alerts.buttons.element(boundBy: 1)
        tapIfShown(ask, 10)
        picture("4 settings")
        XCTAssert(app.staticTexts["AutoFill is on"].waitForExistence(timeout: 10), "AutoFill isn't on")
    }

    private func open(_ path: String) {
        XCUIDevice.shared.system.open(URL(string: setting("SITE") + path)!)
        XCTAssert(safari.wait(for: .runningForeground, timeout: 20))
        tapIfShown(safari.buttons["Continue"], 3)
    }

    private func passkeyInSafari() throws {
        open("/passkey")
        tap(safari.buttons["Make passkey"], until: { !safari.staticTexts["Ready"].exists })
        guard let save = through(["Add Passkey", "Continue", "Use Face ID"], to: "Save as a new item") else { return }
        picture("5 make")
        press(save)
        XCTAssert(safari.staticTexts["Made it"].waitForExistence(timeout: 20), "no passkey made")
        tap(safari.buttons["Use passkey"], until: { !safari.staticTexts["Made it"].exists })
        _ = through(["Use Passkey", "Continue", "Use Face ID"], to: "Signed in")
        picture("7 signed in")
    }

    private func passwordInSafari() throws {
        open("/login")
        tap(safari.textFields["User"], until: { safari.keyboards.firstMatch.exists })
        picture("8 suggestion")
        // Above the keyboard.
        let suggestion = safari.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'plain'")).firstMatch
        if suggestion.waitForExistence(timeout: 10) {
            picture("8 suggested")
            press(suggestion)
            // Obscura asks for a face, then fills.
            for _ in 0..<10 where safari.textFields["User"].value as? String != "plain" {
                if let face = anywhere(["Use Face ID"]) { press(face) }
                Thread.sleep(forTimeInterval: 2)
            }
            picture("8 filled")
            XCTAssertEqual(safari.textFields["User"].value as? String, "plain", "the suggestion didn't fill")
        } else {
            let tree = XCTAttachment(string: safari.debugDescription)
            tree.name = "tree"
            tree.lifetime = .keepAlways
            add(tree)
            XCTFail("no suggestion above the keyboard")
        }

        // By choosing from Obscura's list.
        open("/login?again")
        tap(safari.textFields["User"], until: { safari.keyboards.firstMatch.exists })
        let key = safari.buttons.matching(NSPredicate(format: "label IN {'Passwords', 'AutoFill Passwords', 'AutoFill Password'}")).firstMatch
        picture("8 key")
        tap(key)
        if let row = through(["Obscura", "Use Face ID"], to: "Test site") {
            picture("8 choose")
            press(row)
        }
        Thread.sleep(forTimeInterval: 6)
        picture("8 chosen")
        tap(safari.buttons["Go"], 20)
        XCTAssert(safari.staticTexts["Welcome"].waitForExistence(timeout: 20), "the site refused the password")
    }

    private func lockAndUnlock() {
        app.activate()
        // Left for longer than the grace, by now.
        XCTAssert(app.secureTextFields["master"].waitForExistence(timeout: 10) || app.buttons["Add"].exists)
        tapIfShown(app.buttons["Use Face ID"], 5)
        XCTAssert(app.buttons["Add"].waitForExistence(timeout: 20))
        XCTAssert(app.staticTexts["localhost"].waitForExistence(timeout: 10), "the passkey made in Safari is here")
        picture("9 home")
    }
}
