import XCTest

/// Run by scripts/test-ios.sh, which provides the server, the website and a
/// face for Face ID.
@MainActor
final class ObscuraUITests: XCTestCase {
    private let app = XCUIApplication()
    private let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private let master = "lantern gravel mosaic otter"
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

    /// A sheet can close between finding its button and pressing it, which
    /// XCTest counts as failing.
    private func pressIfStillThere(_ element: XCUIElement) {
        guard let frame = try? element.snapshot().frame else { return }
        springboard.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: frame.midX, dy: frame.midY)).tap()
    }

    private func type(_ text: String, into element: XCUIElement, line: UInt = #line) {
        // As a person would, if the keyboard is over it.
        let keyboard = app.keyboards.firstMatch
        if keyboard.exists, element.exists, element.frame.maxY > keyboard.frame.minY - 50 { app.swipeUp() }
        tap(element, line: line)
        element.typeText(text)
    }

    /// Whichever turns up, of things iOS may or may not ask.
    private func tapIfShown(_ element: XCUIElement, _ seconds: Double = 5) {
        if element.waitForExistence(timeout: seconds) { press(element) }
    }

    /// Safari can show a page well before it takes taps on it.
    private func tap(_ element: XCUIElement, until worked: () -> Bool, line: UInt = #line) {
        guard element.waitForExistence(timeout: 60) else { return XCTFail("no \(element)", line: line) }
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
                    if found.exists, found.isEnabled { return found }
                }
            }
        }
        return nil
    }

    /// Goes through iOS's own sheets, whose words change between versions,
    /// until `wanted` is there.
    private func through(_ words: [String], to wanted: String, line: UInt = #line) -> XCUIElement? {
        let end = Date(timeIntervalSinceNow: 60)
        var pressed: [String: Date] = [:]
        while Date() < end {
            if let found = anywhere([wanted]) { return found }
            // A sheet can still be there, on its way out, after its button worked.
            let due = words.filter { (pressed[$0] ?? .distantPast).timeIntervalSinceNow < -12 }
            for word in due {
                guard let next = anywhere([word]) else { continue }
                picture("sheet")
                pressed[word] = Date()
                pressIfStillThere(next)
                break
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
        makePasswords()
        turnOnAutoFill()
        try passkeyInSafari()
        try passwordInSafari()
        lockAndUnlock()
        useFolders()
        changePassword()
        lockAndUnlock()
    }

    private func useFolders() {
        tap(app.buttons["Organise"])
        tap(app.staticTexts["Plain site"])
        tap(app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Folder'")).firstMatch)
        tap(app.buttons["Shopping"])
        picture("11 organise")
        tap(app.buttons["Move 1 to Shopping"])
        XCTAssert(app.staticTexts["Tick items to move them to a folder, or delete them."].waitForExistence(timeout: 10))
        tap(app.navigationBars.buttons.firstMatch)
        tap(app.staticTexts["Shopping"])
        XCTAssert(app.staticTexts["Plain site"].waitForExistence(timeout: 5), "it isn't in the folder")
        picture("11 folder")
        // Changed and deleted from its own page.
        tap(app.staticTexts["Plain site"])
        tap(app.navigationBars.buttons["Edit"])
        type(" two", into: app.textFields["Name"])
        tap(app.buttons["Save"])
        XCTAssert(app.navigationBars["Plain site two"].waitForExistence(timeout: 10), "it wasn't renamed")
        app.swipeUp()
        tap(app.buttons["Delete item"])
        picture("11 delete")
        tap(app.buttons["Delete"])
        XCTAssert(app.staticTexts["Test site"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["Shopping"].exists, "its folder is still there")
    }

    private func changePassword() {
        let next = "velvet quarry thimble oak"
        tap(app.buttons["Settings"])
        tap(app.buttons["Change the master password"])
        type(master, into: app.secureTextFields["Master password"])
        type(next, into: app.secureTextFields["Next"])
        type(next + "\n", into: app.secureTextFields["Again"])
        picture("10 new password")
        app.swipeUp()
        tap(app.buttons["Change it"])
        XCTAssert(app.staticTexts["Everything has new keys"].waitForExistence(timeout: 40), "the password didn't change")
        picture("10 changed")
        tap(app.navigationBars.buttons.firstMatch)
    }

    private func createAccount() {
        tap(app.staticTexts["I have an invitation"])
        type(setting("SERVER"), into: app.textFields["Server"])
        type(setting("INVITE"), into: app.textFields["Invitation"])
        type(master, into: app.secureTextFields["Master password"])
        type(master + "\n", into: app.secureTextFields["Again"])
        tap(app.buttons["Create account"])
        XCTAssert(app.staticTexts["kit Secret key"].waitForExistence(timeout: 60), "no account made")
        picture("1 kit")
        let saved = app.switches.firstMatch
        // A slow simulator can miss it while the page is still settling.
        for _ in 0..<5 where !app.buttons["Done"].isEnabled {
            saved.switches.firstMatch.exists ? saved.switches.firstMatch.tap() : saved.tap()
            for _ in 0..<6 where !app.buttons["Done"].isEnabled { Thread.sleep(forTimeInterval: 0.5) }
        }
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

    private func makePasswords() {
        tap(app.buttons["Settings"])
        tap(app.buttons["How new passwords are made"])
        let phrase = app.staticTexts["phrase example"]
        XCTAssert(phrase.waitForExistence(timeout: 10))
        XCTAssertEqual(phrase.label.split(separator: "-").count, 5, phrase.label)
        tap(app.steppers.element(boundBy: 1).buttons.element(boundBy: 1))
        XCTAssert(app.staticTexts["Words: 6"].waitForExistence(timeout: 5))
        picture("3 recipe")
        tap(app.navigationBars.buttons.firstMatch)
        tap(app.navigationBars.buttons.firstMatch)
        tap(app.buttons["Add"])
        let box = app.textFields["Password"]
        let made = { (box.value as? String) ?? "" }
        tap(app.buttons["Generate a pass phrase"])
        expectation(for: NSPredicate { _, _ in made().split(separator: "-").count == 6 }, evaluatedWith: nil)
        waitForExpectations(timeout: 10)
        tap(app.buttons["Generate a password"])
        expectation(for: NSPredicate { _, _ in made().count == 20 }, evaluatedWith: nil)
        waitForExpectations(timeout: 10)
        picture("3 generated")
        tap(app.buttons["Cancel"])
        tap(app.buttons["Discard changes"])
        XCTAssert(app.staticTexts["Plain site"].waitForExistence(timeout: 5))
    }

    private func turnOnAutoFill() {
        tap(app.buttons["Settings"])
        tap(app.buttons["Turn on AutoFill"])
        // iOS asks, sometimes only after a while.
        let on = NSPredicate(format: "label IN {'Turn On', 'Turn on'}")
        for _ in 0..<60 where !app.staticTexts["AutoFill is on"].exists {
            for place in [springboard, app] where place.buttons.matching(on).firstMatch.exists {
                press(place.buttons.matching(on).firstMatch)
            }
            Thread.sleep(forTimeInterval: 1)
        }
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
        let user = safari.textFields["User"]
        let sheet = safari.buttons["Fill Password"]
        let keyboard = safari.keyboards.firstMatch

        // iOS suggests the one without a port. It isn't told about the page's.
        open("/login")
        tap(user, until: { sheet.exists || keyboard.exists })
        picture("8 suggestion")
        // After Face ID, iOS fills and submits the form.
        _ = through(["Fill Password", "Use Face ID"], to: "Welcome plain")
        picture("8 filled")

        // The other, from Obscura's list.
        open("/login?again")
        tap(user, until: { sheet.exists || keyboard.exists })
        if sheet.exists {
            press(safari.buttons.matching(identifier: "xmark").firstMatch)
            tap(user, until: { keyboard.exists && !sheet.exists })
        }
        picture("9 keyboard")
        let key = safari.buttons.matching(NSPredicate(format: "label IN {'Passwords', 'AutoFill Passwords', 'AutoFill Password', 'Password Auto-fill'}")).firstMatch
        tap(key)
        guard let row = through(["Obscura", "Use Face ID"], to: "Test site") else { return }
        picture("9 choose")
        press(row)
        // Here it may leave submitting to the person.
        Thread.sleep(forTimeInterval: 6)
        picture("9 chosen")
        _ = through(["Go"], to: "Welcome me")
    }

    private func lockAndUnlock() {
        // Left for longer than the grace. What's under the lock screen is still
        // there to a test, so go by the lock screen.
        let locked = app.secureTextFields["master"]
        XCUIDevice.shared.press(.home)
        Thread.sleep(forTimeInterval: 25)
        app.activate()
        // It asks for a face by itself; the one that keeps turning up unlocks it.
        let end = Date(timeIntervalSinceNow: 30)
        while locked.exists, Date() < end { Thread.sleep(forTimeInterval: 0.5) }
        if locked.exists {
            picture("no face")
            XCTFail("Face ID didn't unlock by itself")
            tap(app.buttons["Use Face ID"])
            Thread.sleep(forTimeInterval: 10)
            XCTAssertFalse(locked.exists, "nor when asked")
        }
        XCTAssert(app.staticTexts["localhost"].waitForExistence(timeout: 10), "the passkey made in Safari is here")
        picture("last home")
    }
}
