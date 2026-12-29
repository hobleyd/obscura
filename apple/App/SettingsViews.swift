import AuthenticationServices
import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @Environment(Model.self) private var model
    @Environment(\.scenePhase) private var phase
    @State private var autofill: Bool?

    var body: some View {
        List {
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
                Text("Lets Obscura fill passwords, codes and passkeys in Safari and apps. iOS keeps a list of your usernames and the sites they're for, so it can suggest them.")
            }
            Section {
                NavigationLink("Import from Bitwarden or 2FAS", value: Page.importing)
                NavigationLink("Devices signed in", value: Page.devices)
                NavigationLink("Show the emergency kit", value: Page.showKit)
            }
            Section {
                Button("Lock now") { Task { await model.lock() } }
                NavigationLink(value: Page.remove) { Text("Remove from this device").foregroundStyle(.red) }
            } footer: {
                Text("Obscura locks \(Model.grace) seconds after you leave it.")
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

struct DevicesView: View {
    @Environment(Model.self) private var model
    @State private var devices: [Device] = []
    @State private var problem: String?

    var body: some View {
        List {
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
                            TaskButton("Sign out", problem: $problem) {
                                try await model.keeper.signOut(device.id)
                                try await load()
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            } footer: {
                if !devices.isEmpty {
                    Text("Signing a device out stops it syncing until its owner unlocks it again. It keeps its own encrypted copy.")
                }
            }
        }
        .navigationTitle("Devices signed in")
        .task { do { try await load() } catch { problem = Problem.words(for: error) } }
    }

    private func load() async throws { devices = try await model.keeper.devices() }
}

struct ImportView: View {
    @Environment(Model.self) private var model
    @State private var choosing = false
    @State private var file: Data?
    @State private var name = ""
    @State private var password = ""
    @State private var preview: Preview?
    @State private var joined: Set<Int> = []
    @State private var done: Int?
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            if let done {
                Section {
                    Text("Imported \(done).")
                } footer: {
                    Text("Now delete the export file, and empty Recently Deleted in Files.")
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
                        joined = Set(read.codes.indices.filter { read.codes[$0].home != nil })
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
        let matched = preview.codes.indices.filter { preview.codes[$0].home != nil }
        if !matched.isEmpty {
            Section {
                ForEach(matched, id: \.self) { i in
                    Toggle(isOn: Binding { joined.contains(i) } set: { if $0 { joined.insert(i) } else { joined.remove(i) } }) {
                        VStack(alignment: .leading) {
                            Text("\(preview.codes[i].issuer) \(preview.codes[i].account)")
                            Text("Put in \(preview.codes[i].home ?? "")").font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                }
            } footer: {
                Text("The rest become items of their own.")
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
                done = try await model.keeper.importPreviewed(joined: joined.sorted())
                file = nil
                await model.changed()
            }
        }
    }
}
