import SwiftUI

struct WelcomeView: View {
    var body: some View {
        Rows {
            Section {
                NavigationLink { CreateView() } label: {
                    VStack(alignment: .leading) {
                        Text("I have an invitation").font(.headline)
                        Text("Make a new account").foregroundStyle(.secondary)
                    }
                }
                NavigationLink { JoinView() } label: {
                    VStack(alignment: .leading) {
                        Text("I already use Obscura").font(.headline)
                        Text("Add this device, using your emergency kit").foregroundStyle(.secondary)
                    }
                }
            } footer: {
                Text("Your passwords are encrypted on this device before they're sent to your server, which can't read them.")
            }
        }
        .navigationTitle("Obscura")
    }
}

let passwordNote = "Four or more random words are strong and easy to type. No one can reset it for you. It's checked against lists of stolen passwords: that sends the first 5 digits of its hash, never the password."

/// A field for things autocorrect would ruin.
struct ExactField: View {
    var name: String
    @Binding var text: String
    var prompt = ""
    var body: some View {
        LabeledContent(name) {
            TextField(name, text: $text, prompt: Text(prompt))
                .multilineTextAlignment(.trailing)
                .autocorrectionDisabled()
                .typing(.exactly)
                .accessibilityIdentifier(name)
                // Or a Mac shows its name twice.
                .labelsHidden()
        }
    }
}

struct CreateView: View {
    @Environment(Model.self) private var model
    @State private var server = ""
    @State private var invite = ""
    @State private var password = ""
    @State private var again = ""
    @State private var device = deviceName
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                ExactField(name: "Server", text: $server, prompt: "https://vault.example").typing(.address)
                ExactField(name: "Invitation", text: $invite)
                ExactField(name: "Device name", text: $device)
            }
            Section {
                // Not `.newPassword`: iOS would offer to save this elsewhere.
                SecureField("Master password", text: $password).textContentType(.oneTimeCode).accessibilityIdentifier("Master password")
                SecureField("Master password again", text: $again).textContentType(.oneTimeCode).accessibilityIdentifier("Again")
            } footer: {
                Text(passwordNote)
            }
            TaskButton("Create account", problem: $problem) {
                guard password == again else { throw Problem("The two passwords are different.") }
                model.created(try await model.keeper.create(server: server, invite: invite, password: password, device: device))
            }
            .disabled(server.isEmpty || invite.isEmpty || password.isEmpty || device.isEmpty)
        }
        .navigationTitle("New account")
    }
}

struct JoinView: View {
    @Environment(Model.self) private var model
    @State private var server = ""
    @State private var account = ""
    @State private var secret = ""
    @State private var password = ""
    @State private var device = deviceName
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                ExactField(name: "Server", text: $server, prompt: "https://vault.example").typing(.address)
                ExactField(name: "Account id", text: $account)
                ExactField(name: "Secret key", text: $secret, prompt: "OB1-…").typing(.capitals)
            } header: {
                Text("From your emergency kit")
            } footer: {
                #if os(iOS)
                Text("To scan them from paper, tap a field and choose Scan Text.")
                #endif
            }
            Section {
                SecureField("Master password", text: $password).textContentType(.oneTimeCode).accessibilityIdentifier("Master password")
                ExactField(name: "Device name", text: $device)
            }
            TaskButton("Add this device", problem: $problem) {
                try await model.keeper.join(
                    server: server, account: account, secretKey: secret, password: password, device: device)
                await model.opened()
            }
            .disabled(server.isEmpty || account.isEmpty || secret.isEmpty || password.isEmpty || device.isEmpty)
        }
        .navigationTitle("Add this device")
    }
}

struct KitView: View {
    @Environment(Model.self) private var model
    var kit: Kit
    var first = false
    @State private var saved = false

    var body: some View {
        Form {
            Section {
                ForEach(kit.lines, id: \.0) { name, value in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(name).font(.subheadline).foregroundStyle(.secondary)
                        Text(value).monospaced().textSelection(.enabled).accessibilityIdentifier("kit \(name)")
                    }
                }
            } footer: {
                Text("You need this and your master password to use Obscura anywhere new. Without it, your passwords can't be recovered by anyone.")
            }
            Section {
                Button("Print", systemImage: "printer", action: printKit)
                if first {
                    Toggle("I've printed this or written it down, and put it somewhere safe", isOn: $saved)
                    Button("Done") { Task { await model.opened() } }.disabled(!saved)
                }
            }
        }
        .navigationTitle("Emergency kit")
    }

    private func printKit() { kit.print() }
}

/// One that replaces another, and only counts once its keys are in use.
struct NewKitView: View {
    @Environment(Model.self) private var model
    var kit: Kit
    @State private var saved = false
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                ForEach(kit.lines, id: \.0) { name, value in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(name).font(.subheadline).foregroundStyle(.secondary)
                        Text(value).monospaced().textSelection(.enabled).accessibilityIdentifier("kit \(name)")
                    }
                }
            } header: {
                Text("Print this now")
            } footer: {
                Text("Nothing has changed yet: your old kit works until you choose “Use the new keys”, and never after that.")
            }
            Section {
                Button("Print", systemImage: "printer") { kit.print() }
                Toggle("I've printed this or written it down, and put it somewhere safe", isOn: $saved)
                TaskButton("Use the new keys", problem: $problem) {
                    try await model.keeper.finishKeys()
                    await model.keysChanged(true)
                }
                .disabled(!saved)
            }
        }
        .navigationTitle("Your new emergency kit")
        .inlineTitle()
    }
}

extension Kit {
    var lines: [(String, String)] { [("Server", server), ("Account id", account), ("Secret key", secret_key)] }

    @MainActor func print() {
        #if os(macOS)
        let words = NSMutableAttributedString()
        let add = { (text: String, font: NSFont) in
            words.append(NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: NSColor.black]))
        }
        let plain = NSFont.systemFont(ofSize: 12)
        add("Obscura emergency kit\n\n", .boldSystemFont(ofSize: 24))
        for (name, value) in lines {
            add("\(name)\n", plain)
            add("\(value)\n\n", .monospacedSystemFont(ofSize: 13, weight: .bold))
        }
        add("Master password (by hand, if you wish)\n\n\n______________________________\n\n", plain)
        add("With this and the master password, anyone can read everything in the vault.", plain)
        let page = NSTextView(frame: NSRect(x: 0, y: 0, width: 450, height: 640))
        page.textStorage?.setAttributedString(words)
        let paper = NSPrintInfo()
        (paper.topMargin, paper.bottomMargin, paper.leftMargin, paper.rightMargin) = (72, 72, 72, 72)
        NSPrintOperation(view: page, printInfo: paper).run()
        #else
        let rows = lines.map { "<p>\($0.0)<br><b style='font-family:monospace'>\($0.1)</b></p>" }.joined()
        let page = UIMarkupTextPrintFormatter(markupText: """
            <h1>Obscura emergency kit</h1>\(rows)<p>Master password (by hand, if you wish)<br><br>______________________________</p>
            <p>With this and the master password, anyone can read everything in the vault.</p>
            """)
        page.perPageContentInsets = UIEdgeInsets(top: 72, left: 72, bottom: 72, right: 72)
        let printer = UIPrintInteractionController.shared
        printer.printFormatter = page
        printer.present(animated: true)
        #endif
    }
}
