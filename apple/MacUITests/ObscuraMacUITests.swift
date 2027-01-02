import XCTest

/// Run by scripts/test-mac.sh, which provides the server.
@MainActor
final class ObscuraMacUITests: XCTestCase {
    private let app = XCUIApplication()
    private let master = "lantern gravel mosaic otter"
    private func setting(_ name: String) -> String { ProcessInfo.processInfo.environment[name]! }

    override func setUp() async throws { continueAfterFailure = true }

    override func tearDown() async throws {
        picture("end")
        let tree = XCTAttachment(string: app.debugDescription)
        (tree.name, tree.lifetime) = ("tree", .keepAlways)
        add(tree)
        app.terminate()
    }

    private func picture(_ name: String) {
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        (shot.name, shot.lifetime) = (name, .keepAlways)
        add(shot)
    }

    private func click(_ element: XCUIElement, _ seconds: Double = 15, line: UInt = #line) {
        guard element.waitForExistence(timeout: seconds) else {
            picture("missing at \(line)")
            let tree = XCTAttachment(string: app.windows.firstMatch.debugDescription)
            (tree.name, tree.lifetime) = ("tree at \(line)", .keepAlways)
            add(tree)
            return XCTFail("no \(element)", line: line)
        }
        element.click()
    }

    private func type(_ text: String, into element: XCUIElement, line: UInt = #line) {
        click(element, line: line)
        element.typeText(text)
    }

    /// Whatever kind of thing macOS says it is. A row's label is all its words.
    private func named(_ name: String, in place: XCUIElement? = nil) -> XCUIElement {
        let words = NSPredicate(format: "label == %@ OR label BEGINSWITH %@ OR title == %@ OR value == %@ OR identifier == %@", name, name + ", ", name, name, name)
        return (place ?? app.windows.firstMatch).descendants(matching: .any).matching(words).firstMatch
    }

    /// The items on the left.
    private var sidebar: XCUIElement { app.outlines.firstMatch }

    private func button(_ name: String) -> XCUIElement { app.windows.firstMatch.buttons[name].firstMatch } // not the Touch Bar's

    func testEverything() {
        app.launch()
        createAccount()
        addLogin()
        makePasswords()
        organise()
        keepAnEdit()
        lockAndUnlock()
    }

    private func createAccount() {
        click(named("I have an invitation"))
        picture("1 new account")
        type(setting("SERVER"), into: app.textFields["Server"])
        type(setting("INVITE"), into: app.textFields["Invitation"])
        type(master, into: app.secureTextFields["Master password"])
        type(master, into: app.secureTextFields["Again"])
        click(button("Create account"))
        XCTAssert(named("kit Secret key").waitForExistence(timeout: 60), "no account made")
        picture("1 kit")
        let saved = app.switches.firstMatch.exists ? app.switches.firstMatch : app.checkBoxes.firstMatch
        click(saved)
        click(button("Done"))
        XCTAssert(named("Nothing here yet").waitForExistence(timeout: 10))
        picture("2 empty")
    }

    private func addLogin() {
        for (name, user) in [("Test site", "me"), ("Another site", "you")] {
            click(button("Add"))
            type(name, into: app.textFields["Name"])
            type(user, into: app.textFields["Username"])
            type("hunter2-test", into: app.textFields["Password"])
            type("https://site.example", into: app.textFields["Add website"])
            type("JBSWY3DPEHPK3PXP", into: app.textFields["Add code"])
            picture("3 new item")
            click(button("Save"))
            XCTAssert(named("code").waitForExistence(timeout: 10), "it wasn't saved")
        }
        picture("3 item")
        XCTAssertFalse(named("status").exists, "not synced")
    }

    private func makePasswords() {
        app.typeKey(",", modifierFlags: .command)
        picture("4 settings")
        click(named("How new passwords are made"))
        XCTAssert(named("phrase example").waitForExistence(timeout: 10))
        picture("4 recipe")
        app.typeKey("n", modifierFlags: .command)
        let box = app.textFields["Password"]
        click(button("Generate a pass phrase"))
        XCTAssert(wait { self.text(box).split(separator: "-").count == 5 }, text(box))
        click(button("Generate a password"))
        XCTAssert(wait { self.text(box).count == 20 }, text(box))
        picture("4 generated")
        // Choosing something else asks first.
        click(named("Test site", in: sidebar))
        click(button("Discard changes"))
        XCTAssert(named("code").waitForExistence(timeout: 10))
    }

    private func organise() {
        click(button("Organise"))
        picture("5 organise")
        // The list beside the sidebar, whichever kind it is.
        let list = app.outlines.count > 1 ? app.outlines.element(boundBy: 1) : app.tables.firstMatch
        click(named("Another site", in: list))
        click(app.popUpButtons.firstMatch)
        click(app.menuItems["New folder…"])
        type("Shopping", into: app.textFields["New folder's name"])
        picture("5 folder")
        click(button("Move 1 to Shopping"))
        // Folders start closed, and a click opens or closes one.
        let inside = named("Another site", in: sidebar)
        XCTAssert(button("Shopping").waitForExistence(timeout: 10), "no folder in the sidebar")
        XCTAssert(wait { !inside.exists && !self.named("Test site", in: self.sidebar).exists }, "a folder started open")
        picture("5 closed")
        click(button("Shopping"))
        XCTAssert(inside.waitForExistence(timeout: 10), "it isn't in the folder")
        XCTAssertFalse(named("Test site", in: sidebar).exists, "another folder opened too")
        picture("5 open")
        click(button("Shopping"))
        XCTAssert(wait { !inside.exists }, "the folder didn't close")
        // What's in a folder can be chosen.
        click(button("Shopping"))
        click(inside)
        XCTAssert(named("code").waitForExistence(timeout: 10), "choosing from a folder didn't show it")
        click(button("Change Shopping"))
        XCTAssert(wait { self.named("Another site", in: self.app.scrollViews.element(boundBy: self.app.scrollViews.count - 1)).exists }, "the folder's page didn't open")
        picture("5 folder's page")
    }

    private func keepAnEdit() {
        click(button("No folder"))
        click(named("Test site", in: sidebar))
        click(button("Edit"))
        type(" two", into: app.textFields["Name"])
    }

    private func lockAndUnlock() {
        app.typeKey("l", modifierFlags: .command)
        let box = app.secureTextFields["master"]
        XCTAssert(box.waitForExistence(timeout: 10), "it didn't lock")
        XCTAssertFalse(named("Another site").exists, "still there when locked")
        picture("6 locked")
        type("wrong", into: box)
        click(button("Unlock"))
        XCTAssert(named("problem").waitForExistence(timeout: 30), "a wrong password wasn't refused")
        box.click()
        box.typeKey("a", modifierFlags: .command)
        box.typeText(master + "\r")
        XCTAssert(app.textFields["Name"].waitForExistence(timeout: 30), "it didn't unlock")
        XCTAssert(text(app.textFields["Name"]).contains("two"), "the edit was lost")
        picture("6 unlocked")
    }

    private func text(_ element: XCUIElement) -> String { (element.value as? String) ?? "" }

    private func wait(_ seconds: Double = 10, _ ready: () -> Bool) -> Bool {
        let end = Date(timeIntervalSinceNow: seconds)
        while Date() < end {
            if ready() { return true }
            Thread.sleep(forTimeInterval: 0.3)
        }
        return ready()
    }
}
