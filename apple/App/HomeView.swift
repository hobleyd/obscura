import SwiftUI

struct HomeView: View {
    @Environment(Model.self) private var model

    var body: some View {
        @Bindable var model = model
        List {
            StatusRow()
            ForEach(model.newcomers) { NewcomerRow(device: $0) }
            if model.search.isEmpty {
                let folders = model.folders
                if !folders.isEmpty {
                    Section("Folders") {
                        ForEach(folders, id: \.name) { folder in
                            NavigationLink(value: Page.folder(folder.name)) {
                                Label(folder.name, systemImage: "folder").badge(folder.rows.count)
                            }
                        }
                    }
                }
                let loose = model.rows.filter(\.folder.isEmpty)
                if !loose.isEmpty { Section(folders.isEmpty ? "" : "No folder") { RowLinks(rows: loose) } }
            } else {
                RowLinks(rows: model.rows)
            }
        }
        .overlay {
            if model.rows.isEmpty {
                if model.search.isEmpty {
                    ContentUnavailableView(
                        "Nothing here yet", systemImage: "key",
                        description: Text("Add a login, or import from Bitwarden or 2FAS in Settings."))
                } else {
                    ContentUnavailableView.search(text: model.search)
                }
            }
        }
        .searchable(text: $model.search)
        .task(id: model.search) { await model.reload() }
        .refreshable { await model.sync() }
        .navigationTitle("Obscura")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("Settings", systemImage: "gearshape") { model.path.append(.settings) }
            }
            if !model.rows.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button("Organise", systemImage: "folder.badge.gearshape") { model.path.append(.organise) }
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Add", systemImage: "plus") { model.path.append(.edit(nil)) }
            }
        }
        .navigationDestination(for: Page.self) { page in
            switch page {
            case .item(let id): ItemView(id: id)
            case .edit(let id): EditView(id: id)
            case .settings: SettingsView()
            case .devices: DevicesView()
            case .importing: ImportView()
            case .recipe: RecipeView()
            case .showKit: PasswordView(title: "Emergency kit", button: "Show it") {
                let kit = try await model.keeper.kit(password: $0)
                model.path[model.path.count - 1] = .kit(kit)
            }
            case .kit(let kit): KitView(kit: kit)
            case .newPassword: NewPasswordView()
            case .shutOut(let device): ShutOutView(device: device)
            case .newKit(let kit): NewKitView(kit: kit)
            case .keysChanged(let newKit): KeysChangedView(newKit: newKit)
            case .renew: RenewView()
            case .folder(let name): FolderView(name: name)
            case .organise: OrganiseView()
            case .remove: PasswordView(
                title: "Remove from this device", button: "Remove", role: .destructive,
                note: "Your account and other devices aren't affected. You'll need your emergency kit to add this device again. Changes that haven't been sent will be lost."
            ) {
                try await model.keeper.forget(password: $0)
                await model.forgotten()
            }
            }
        }
    }
}

/// Someone with the kit and the master password. Usually the person.
struct NewcomerRow: View {
    @Environment(Model.self) private var model
    var device: Device
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(
                "\(device.name) signed in to your account on \(Date(timeIntervalSince1970: device.signed_in).formatted()). Was that you?",
                systemImage: "person.badge.key")
                .foregroundStyle(.orange)
                .accessibilityIdentifier("newcomer")
            ProblemRow(problem: problem)
            HStack {
                TaskButton("Yes", problem: $problem) {
                    try await model.keeper.know(device.id)
                    await model.reload()
                }
                Spacer()
                Button("No, shut it out", role: .destructive) { model.path.append(.shutOut(device)) }
            }
            .buttonStyle(.borderless)
        }
        .font(.subheadline)
    }
}

struct StatusRow: View {
    @Environment(Model.self) private var model

    private var words: String? {
        let status = model.status
        let waiting = model.unsent == 0 ? "" : model.unsent == 1
            ? " 1 change will be sent when it's back." : " \(model.unsent) changes will be sent when it's back."
        if !status.online {
            let when = status.at.map { " from \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""
            return "The server can't be reached. You're using the copy saved here\(when).\(waiting)"
        }
        if let problem = status.problem { return "Not syncing: \(problem)" }
        return status.conflict ? "An item was changed in two places. Look for “(conflicting copy)”." : nil
    }

    var body: some View {
        if model.status.changed {
            NavigationLink(value: Page.renew) {
                Label("\(Problem.changed.text) This one has stopped syncing. Tap to continue.", systemImage: "exclamationmark.triangle")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            }
            .accessibilityIdentifier("status")
        } else if let words {
            Label(words, systemImage: model.status.online ? "exclamationmark.triangle" : "wifi.slash")
                .font(.subheadline)
                .foregroundStyle(.orange)
                .accessibilityIdentifier("status")
        }
    }
}

struct PasswordView: View {
    var title: String
    var button: String
    var role: ButtonRole?
    var note: String?
    var run: (String) async throws -> Void
    @State private var password = ""
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                SecureField("Master password", text: $password).textContentType(.password).accessibilityIdentifier("Master password")
                TaskButton(button, role: role, problem: $problem) { try await run(password) }.disabled(password.isEmpty)
            } footer: {
                if let note { Text(note) }
            }
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }
}
