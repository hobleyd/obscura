import AuthenticationServices
import SwiftUI
import UniformTypeIdentifiers
#if os(macOS)
import SafariServices
#endif

struct SettingsView: View {
    @Environment(Model.self) private var model
    @Environment(\.scenePhase) private var phase
    @State private var autofill: Bool?

    var body: some View {
        Rows {
            Section {
                if autofill == true {
                    Label("AutoFill is on", systemImage: "checkmark.circle")
                } else {
                    Button("Turn on AutoFill") {
                        Task {
                            guard await ASSettingsHelper.requestToTurnOnCredentialProviderExtension() else { return await check() }
                            autofill = true
                            // iOS can take a moment to agree that it's on, and takes no suggestions until then.
                            for _ in 0..<20 where await !ASCredentialIdentityStore.shared.state().isEnabled {
                                try? await Task.sleep(for: .milliseconds(250))
                            }
                            await Suggestions.update(from: model.keeper)
                        }
                    }
                }
                Button("AutoFill settings") { Task { try? await ASSettingsHelper.openCredentialProviderAppSettings() } }
            } footer: {
                Text("Lets Obscura fill passwords, codes and passkeys in Safari and apps. \(systemName) keeps a list of your usernames and the sites they're for, so it can suggest them.")
            }
            #if os(macOS)
            Section {
                Button("Safari extension settings") {
                    Task { try? await SFSafariApplication.showPreferencesForExtension(withIdentifier: Bundle.main.bundleIdentifier! + ".safari") }
                }
            } footer: {
                Text("Turn on Obscura there for an icon in password boxes that makes a new password and saves it, on sites that have none saved.")
            }
            #endif
            Section {
                NavigationLink("Import from Bitwarden or 2FAS", value: Page.importing)
                NavigationLink("How new passwords are made", value: Page.recipe)
                NavigationLink("Change the master password", value: Page.newPassword)
                NavigationLink("Devices signed in", value: Page.devices)
                NavigationLink("Show the emergency kit", value: Page.showKit)
            }
            Section {
                Button("Lock now") { Task { await model.lock() } }
                NavigationLink(value: Page.remove) { Text("Remove from this device").foregroundStyle(.red) }
            } footer: {
                Text(Model.locks)
            }
        }
        .navigationTitle("Settings")
        .task(id: phase) { await check() }
    }

    /// Also when coming back from iOS's settings, where it may have been turned on.
    private func check() async {
        autofill = await ASCredentialIdentityStore.shared.state().isEnabled
        await Suggestions.update(from: model.keeper)
    }
}

/// How new passwords and pass phrases are made. The core fills in what's missing.
struct Recipe: Codable, Equatable {
    var length: Int
    var symbols: String
    var words: Int
    var separator: String

    /// The nearest to `text` that can be followed.
    init(_ text: String) throws { self = try JSONDecoder().decode(Self.self, from: Data(recipe(text: text).utf8)) }

    var text: String { get throws { String(decoding: try JSONEncoder().encode(self), as: UTF8.self) } }
}

struct RecipeView: View {
    @Environment(Model.self) private var model
    @State private var now: Recipe?
    /// The last of the changes, which are saved one after another.
    @State private var saving: Task<Void, Never>?
    @State private var examples = ["", ""]
    @State private var problem: String?

    private static let separators = [
        ("-", "Hyphen"), (" ", "Space"), (".", "Full stop"), (",", "Comma"), ("_", "Underscore"), ("+", "Plus"), ("=", "Equals"),
        ("/", "Slash"), (":", "Colon"),
    ]

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            if let now {
                let recipe = Binding { now } set: { set($0) }
                Section {
                    Stepper("Characters: \(now.length)", value: recipe.length, in: 8...128)
                    ExactField(name: "Special characters", text: recipe.symbols, prompt: "None").monospaced()
                    Text(examples[0]).monospaced().accessibilityIdentifier("example")
                } header: {
                    Text("Passwords, on all your devices")
                } footer: {
                    Text("Take out any special characters that a site refuses, or all of them for letters and digits only.")
                }
                Section("Pass phrases") {
                    Stepper("Words: \(now.words)", value: recipe.words, in: 4...12)
                    Picker("Between them", selection: recipe.separator) {
                        ForEach(Self.separators, id: \.0) { Text($0.1).tag($0.0) }
                    }
                    Text(examples[1]).monospaced().accessibilityIdentifier("phrase example")
                }
            }
        }
        .navigationTitle("New passwords")
        .inlineTitle()
        .task {
            guard now == nil else { return }
            do { try use(Recipe(await model.keeper.recipe())) } catch { problem = Problem.words(for: error) }
        }
        // Sent once they're done.
        .onDisappear {
            guard let saving else { return }
            Task { await saving.value; await model.changed() }
        }
    }

    /// What's shown is what's kept: the core drops what it can't use.
    private func set(_ new: Recipe) {
        do {
            let tidy = try Recipe(new.text)
            try use(tidy)
            let text = try tidy.text
            saving = Task { [before = saving] in
                await before?.value
                do { try await model.keeper.setRecipe(text) } catch { problem = Problem.words(for: error) }
            }
        } catch { problem = Problem.words(for: error) }
    }

    private func use(_ recipe: Recipe) throws {
        let text = try recipe.text
        examples = [try generate(recipe: text, phrase: false), try generate(recipe: text, phrase: true)]
        now = recipe
        problem = nil
    }
}

struct DevicesView: View {
    @Environment(Model.self) private var model
    @State private var devices: [Device] = []
    @State private var problem: String?

    var body: some View {
        Rows {
            ProblemRow(problem: problem)
            Section {
                ForEach(devices) { device in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(device.current ? "\(device.name) (this one)" : device.name)
                            Text("Last seen \(Date(timeIntervalSince1970: device.last_seen).formatted())")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !device.current {
                            Button("Shut out") { model.path.append(.shutOut(device)) }.buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
        .navigationTitle("Devices signed in")
        .task { do { try await load() } catch { problem = Problem.words(for: error) } }
    }

    private func load() async throws { devices = try await model.keeper.devices() }
}

private let replaceWords = "Also make a new secret key"
private let replaceNote = "Choose this if a device or an emergency kit was lost or stolen. You'll get a new kit to print, and your other devices will need it."

struct NewPasswordView: View {
    @Environment(Model.self) private var model
    @State private var password = ""
    @State private var next = ""
    @State private var again = ""
    @State private var replace = false
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                SecureField("Master password now", text: $password).textContentType(.password).accessibilityIdentifier("Master password")
            } footer: {
                Text("Everything is encrypted again with new keys. Your other devices stop syncing until you type the new password on them.")
            }
            Section {
                SecureField("New master password", text: $next).textContentType(.oneTimeCode).accessibilityIdentifier("Next")
                SecureField("New master password again", text: $again).textContentType(.oneTimeCode).accessibilityIdentifier("Again")
            } footer: {
                Text(passwordNote)
            }
            Section { Toggle(replaceWords, isOn: $replace) } footer: { Text(replaceNote) }
            TaskButton("Change it", problem: $problem) {
                guard next == again else { throw Problem("The two new passwords are different.") }
                try await model.changeKeys(password: password, next: next, replace: replace)
            }
            .disabled(password.isEmpty || next.isEmpty)
        }
        .navigationTitle("Master password")
        .inlineTitle()
    }
}

/// Only new keys do that: a device that has the old ones can always sign in.
struct ShutOutView: View {
    @Environment(Model.self) private var model
    var device: Device
    @State private var password = ""
    @State private var replace = true
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                Text("\(device.name) and your other devices will stop syncing. Each needs your master password before it can start again.")
            } footer: {
                Text("It keeps the copy it already has. If someone else has it, also change the passwords that matter most, on the sites themselves.")
            }
            Section { Toggle(replaceWords, isOn: $replace) } footer: { Text(replaceNote) }
            Section {
                SecureField("Master password", text: $password).textContentType(.password).accessibilityIdentifier("Master password")
                TaskButton("Shut it out", role: .destructive, problem: $problem) {
                    try await model.changeKeys(password: password, replace: replace)
                }
                .disabled(password.isEmpty)
            }
        }
        .navigationTitle("Shut out a device")
        .inlineTitle()
    }
}

struct KeysChangedView: View {
    var newKit: Bool
    var body: some View {
        ContentUnavailableView(
            "Everything has new keys", systemImage: "checkmark.circle",
            description: Text(
                newKit
                    ? "On your other devices, Obscura will ask for your master password and the new secret key. Destroy the old kit."
                    : "On your other devices, Obscura will ask for your master password."))
    }
}

/// After the keys were changed on another device.
struct RenewView: View {
    @Environment(Model.self) private var model
    @State private var password = ""
    @State private var secret = ""
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                SecureField("Master password, as it is now", text: $password).textContentType(.password)
                    .accessibilityIdentifier("Master password")
                ExactField(name: "Secret key", text: $secret, prompt: "If there's a new kit")
                    .typing(.capitals)
                TaskButton("Continue", problem: $problem) {
                    _ = try await model.keeper.renew(password: password, secretKey: secret)
                    model.path = []
                    await model.changed()
                }
                .disabled(password.isEmpty)
            } footer: {
                Text("\(Problem.changed.text) What you've changed here and not sent is kept.")
            }
        }
        .navigationTitle("Sign in again")
        .inlineTitle()
    }
}

struct ImportView: View {
    @Environment(Model.self) private var model
    @State private var choosing = false
    @State private var file: Data?
    @State private var name = ""
    @State private var password = ""
    @State private var preview: Preview?
    /// For a code's place in the preview, the login it goes in.
    @State private var homes: [Int: ImportHome] = [:]
    @State private var done: Int?
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            if let done {
                Section {
                    Text("Imported \(done).")
                } footer: {
                    #if os(macOS)
                    Text("Now delete the export file, and empty the Bin.")
                    #else
                    Text("Now delete the export file, and empty Recently Deleted in Files.")
                    #endif
                }
            } else if let preview {
                review(preview)
            } else {
                Section {
                    Button(file == nil ? "Choose the export file" : name) { choosing = true }
                    SecureField("The export's password", text: $password).textContentType(.oneTimeCode)
                    TaskButton("Read the file", problem: $problem) {
                        guard let file else { return }
                        let read = try await model.keeper.preview(file, password: password)
                        homes = [:]
                        for (i, code) in read.codes.enumerated() {
                            if let id = code.home_id { homes[i] = ImportHome(id: id, name: code.home ?? "") }
                        }
                        preview = read
                    }
                    .disabled(file == nil)
                } footer: {
                    Text("""
                        Import Bitwarden first, then 2FAS, so its codes can be matched to your logins.

                        Bitwarden: Tools, Export vault, “.json (Encrypted)”, “Password protected”.
                        2FAS: Settings, 2FAS Backup, Export to file, with a password.
                        """)
                }
            }
        }
        .navigationTitle("Import")
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { result in
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                (file, name) = (try Data(contentsOf: url), url.lastPathComponent)
            } catch { problem = Problem.words(for: error) }
        }
    }

    @ViewBuilder private func review(_ preview: Preview) -> some View {
        Section {
            if preview.items > 0 { LabeledContent("Items", value: "\(preview.items)") }
            if preview.passkeys > 0 { LabeledContent("Passkeys", value: "\(preview.passkeys)") }
            if !preview.codes.isEmpty { LabeledContent("One-time codes", value: "\(preview.codes.count)") }
        }
        if !preview.codes.isEmpty {
            Section {
                ForEach(preview.codes.indices, id: \.self) { i in
                    NavigationLink {
                        ImportHomePicker(code: preview.codes[i], home: $homes[i])
                    } label: {
                        VStack(alignment: .leading) {
                            Text("\(preview.codes[i].issuer) \(preview.codes[i].account)")
                            Text(homes[i].map { "Put in \($0.name)" } ?? "Becomes an item of its own")
                                .font(.subheadline).foregroundStyle(homes[i] == nil ? .orange : .secondary)
                        }
                    }
                }
            } header: {
                Text("Matched \(homes.count) of \(preview.codes.count)")
            } footer: {
                Text("Choose a code to pick the login it belongs to.")
            }
        }
        if !preview.notices.isEmpty {
            Section("Worth a look") {
                ForEach(Array(preview.notices.enumerated()), id: \.offset) { _, n in
                    Text("\(n.entry.isEmpty ? "Untitled" : n.entry): \(n.message)").font(.subheadline)
                }
            }
        }
        Section {
            TaskButton("Import", problem: $problem) {
                done = try await model.keeper.importPreviewed(homes: homes.mapValues(\.id))
                file = nil
                await model.changed()
            }
        }
    }
}

struct ImportHome: Hashable {
    var id: String
    var name: String
}

/// Picks the login a one-time code being imported goes in, or none.
struct ImportHomePicker: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    var code: Preview.Suggestion
    @Binding var home: ImportHome?
    @State private var search = ""
    @State private var rows: [Row] = []
    @State private var problem: String?

    var body: some View {
        Rows {
            ProblemRow(problem: problem)
            Section {
                choice(nil) { Text("None: make it an item of its own") }
            }
            Section("Logins") {
                ForEach(rows) { row in
                    choice(ImportHome(id: row.id, name: "\(row.name) (\(row.username))")) { RowLabel(row: row) }
                }
            }
        }
        .navigationTitle("\(code.issuer) \(code.account)")
        .inlineTitle()
        .alwaysSearchable($search)
        .task(id: search) {
            do { rows = try await model.keeper.list(search: search) } catch { problem = Problem.words(for: error) }
        }
    }

    private func choice(_ pick: ImportHome?, @ViewBuilder label: () -> some View) -> some View {
        Button {
            home = pick
            dismiss()
        } label: {
            HStack {
                label()
                Spacer()
                if home?.id == pick?.id { Image(systemName: "checkmark").foregroundStyle(.tint) }
            }
        }
        .tint(.primary)
    }
}
