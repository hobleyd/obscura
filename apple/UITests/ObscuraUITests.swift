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

    /// Goes through iOS's own sheets, whose words change between versions,
    /// until `wanted` is there.
    private func through(_ words: [String], to wanted: XCUIElement, line: UInt = #line) {
        let end = Date(timeIntervalSinceNow: 45)
        let any = NSPredicate(format: "label IN %@", words)
        while Date() < end {
            if wanted.exists { return }
            for kind in [XCUIElement.ElementType.button, .staticText] {
                let found = safari.descendants(matching: kind).matching(any).firstMatch
                if found.exists {
                    picture("sheet")
                    press(found)
                    break
                }
            }
            _ = wanted.waitForExistence(timeout: 2)
        }
        tap(wanted, 1, line: line)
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
        tap(safari.buttons["Make passkey"], 20)
        through(["Add Passkey", "Continue"], to: safari.buttons["Save as a new item"])
        picture("5 make")
        tap(safari.buttons["Save as a new item"])
        XCTAssert(safari.staticTexts["Made it"].waitForExistence(timeout: 20))
        tap(safari.buttons["Use passkey"])
        through(["Sign In", "Continue", "Use Passkey"], to: safari.staticTexts["Signed in"])
        picture("7 signed in")
    }

    private func passwordInSafari() throws {
        open("/login")
        tap(safari.textFields["User"], 20)
        picture("8 suggestion")
        // The suggestion above the keyboard.
        let suggestion = safari.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'me' AND label CONTAINS 'localhost'")).firstMatch
        tap(suggestion)
        tap(safari.buttons["Go"], 20)
        XCTAssert(safari.staticTexts["Welcome"].waitForExistence(timeout: 20))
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
