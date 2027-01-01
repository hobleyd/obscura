import SwiftUI

struct ItemView: View {
    @Environment(Model.self) private var model
    var id: String
    @State private var item: Item?
    @State private var codes: [Code] = []
    @State private var problem: String?

    var body: some View {
        Rows {
            ProblemRow(problem: problem)
            if let item {
                contents(item)
                Section {
                    Button("Edit") { model.path.append(.edit(id)) }
                    DeleteButton(ids: [id]) { model.path = [] }
                }
            }
        }
        .navigationTitle(item.map { $0.title.isEmpty ? "Untitled" : $0.title } ?? "")
        .toolbar { Button("Edit") { model.path.append(.edit(id)) } }
        // Again after an edit or a sync.
        .task(id: model.rows) {
            guard model.unlocked else { return }
            do { item = try await model.keeper.item(id) } catch { problem = Problem.words(for: error) }
        }
        .task(id: item?.totp.isEmpty) {
            guard item?.totp.isEmpty == false else { return codes = [] }
            while !Task.isCancelled {
                codes = (try? await model.keeper.codes(id)) ?? []
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    @ViewBuilder private func contents(_ item: Item) -> some View {
        Section {
            if !item.username.isEmpty { ValueRow(name: "Username", value: item.username) }
            if !item.password.isEmpty { ValueRow(name: "Password", value: item.password, secret: true) }
            // Rows of the list itself: inside a view that redraws them, such as a
            // TimelineView, the list doesn't see their backgrounds.
            ForEach(Array(codes.enumerated()), id: \.offset) { _, code in
                #if os(macOS)
                // Its forms have no such thing as a row's background.
                CodeRow(code: code)
                    .padding(6)
                    .background(TimeLeft(left: code.left, period: code.period).clipShape(.rect(cornerRadius: 6)))
                    .padding(-6)
                #else
                CodeRow(code: code).listRowBackground(TimeLeft(left: code.left, period: code.period))
                #endif
            }
            if !item.folder.isEmpty { LabeledContent("Folder", value: item.folder) }
        }
        if !item.places.isEmpty {
            Section("Used for") { ForEach(item.places, id: \.self) { PlaceLabel(place: $0) } }
        }
        if !item.passkeys.isEmpty {
            Section("Passkeys") {
                ForEach(item.passkeys, id: \.self) { p in
                    LabeledContent(p["rp_id"]?.text ?? "", value: (p["user_name"]?.text ?? "") + (p["replaced"] == nil ? "" : " (older)"))
                }
            }
        }
        if !item.fields.isEmpty {
            Section("More") {
                ForEach(item.fields, id: \.self) { f in
                    ValueRow(name: f["name"]?.text ?? "", value: f["value"]?.text ?? "", secret: f["hidden"]?.flag ?? false)
                }
            }
        }
        if !item.notes.isEmpty { Section("Notes") { Text(item.notes).textSelection(.enabled) } }
        if !item.history.isEmpty {
            Section("Earlier passwords") {
                ForEach(item.history, id: \.self) { old in
                    let until = Date(timeIntervalSince1970: Double(old["replaced"]?.number ?? 0))
                    ValueRow(name: "Until \(until.formatted(date: .abbreviated, time: .omitted))", value: old["password"]?.text ?? "", secret: true)
                }
            }
        }
    }
}

struct PlaceLabel: View {
    var place: JSON
    var body: some View {
        let (name, detail) = describe(place: place)
        VStack(alignment: .leading, spacing: 2) {
            Text(name)
            Text(detail).font(.subheadline).foregroundStyle(.secondary)
        }
    }
}

struct ValueRow: View {
    var name: String
    var value: String
    var secret = false
    @State private var shown = false
    @State private var copied = false

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(name).font(.subheadline).foregroundStyle(.secondary)
                Text(secret && !shown ? "••••••••••" : value)
                    .fontDesign(secret ? .monospaced : .default)
                    .accessibilityIdentifier("value \(name)")
            }
            Spacer()
            if secret {
                Button(shown ? "Hide" : "Show", systemImage: shown ? "eye.slash" : "eye") { shown.toggle() }
            }
            Button("Copy \(name)", systemImage: copied ? "checkmark" : "doc.on.doc") {
                copy(value)
                copied = true
                Task { try? await Task.sleep(for: .seconds(2)); copied = false }
            }
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.borderless)
        .sensoryFeedback(.success, trigger: copied) { $1 }
    }
}

struct CodeRow: View {
    var code: Code

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("One-time code").font(.subheadline).foregroundStyle(.secondary)
                Text(code.spaced).font(.title2.monospacedDigit().weight(.semibold)).accessibilityIdentifier("code")
            }
            Spacer()
            Text("\(code.left) s").monospacedDigit().foregroundStyle(.secondary)
            Button("Copy code", systemImage: "doc.on.doc") { copy(code.code) }
                .labelStyle(.iconOnly).buttonStyle(.borderless)
        }
    }
}

/// Behind a code: full when it's new, its left edge moving right each second
/// until it's gone. Green for the first half, amber until the last sixth
/// (15 and 25 seconds of 30), then red.
struct TimeLeft: View {
    var left: Int
    var period: Int

    var body: some View {
        let period = max(period, 1)
        let used = Double(period - left) / Double(period)
        let colour: Color = used < 0.5 ? .green : used < 5.0 / 6 ? Color(red: 1, green: 0.75, blue: 0) : .red
        GeometryReader { box in
            ZStack(alignment: .trailing) {
                #if os(iOS)
                Color(.secondarySystemGroupedBackground)
                #endif
                LinearGradient(colors: [colour.opacity(0.45), colour.opacity(0.15)], startPoint: .leading, endPoint: .trailing)
                    .frame(width: box.size.width * Double(left) / Double(period))
            }
        }
        .animation(.linear(duration: 0.3), value: left)
        .accessibilityHidden(true)
    }
}

/// Asks first.
struct DeleteButton: View {
    @Environment(Model.self) private var model
    var ids: [String]
    var done: () async -> Void
    @State private var asking = false
    @State private var problem: String?

    var body: some View {
        ProblemRow(problem: problem)
        Button(ids.count == 1 ? "Delete item" : "Delete \(ids.count) items", role: .destructive) { asking = true }
            .confirmationDialog(
                ids.count == 1
                    ? "Delete this item, and any passkeys in it, on all your devices?"
                    : "Delete these \(ids.count) items, and any passkeys in them, on all your devices?",
                isPresented: $asking, titleVisibility: .visible
            ) {
                Button("Delete", role: .destructive) {
                    Task {
                        do {
                            try await model.keeper.delete(ids)
                            await done()
                            await model.changed()
                        } catch { problem = Problem.words(for: error) }
                    }
                }
            }
    }
}

struct EditView: View {
    @Environment(Model.self) private var model
    var id: String?
    @State private var item: Item?
    @State private var address = ""
    @State private var exact = false
    @State private var secret = ""
    @State private var problem: String?
    @State private var changed = false
    @State private var leaving = false

    /// A stray swipe back mustn't lose a new password.
    private var unsaved: Bool { changed || !address.isEmpty || !secret.isEmpty }

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            if item != nil {
                fields(Binding { item ?? Item() } set: { new in
                    if new != item { changed = true }
                    item = new
                })
            }
        }
        // Without the button there's no swipe either.
        .navigationBarBackButtonHidden(unsaved)
        .navigationTitle(id == nil ? "New item" : "Edit")
        .inlineTitle()
        .toolbar {
            if unsaved { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { leaving = true } } }
            ToolbarItem(placement: .primaryAction) {
                TaskButton("Save", problem: $problem, run: save).disabled(item?.title.isEmpty ?? true)
            }
        }
        .onChange(of: unsaved, initial: true) { model.unsaved = $1 }
        .onDisappear { model.unsaved = false }
        .confirmationDialog("Discard your changes?", isPresented: $leaving, titleVisibility: .visible) {
            Button("Discard changes", role: .destructive) { _ = model.path.popLast() }
            Button("Keep editing", role: .cancel) {}
        }
        .task {
            guard item == nil else { return }
            guard let id else { return item = Item() }
            do { item = try await model.keeper.item(id) } catch { problem = Problem.words(for: error) }
        }
    }

    @ViewBuilder private func fields(_ item: Binding<Item>) -> some View {
        Section {
            TextField("Name", text: item.title).accessibilityIdentifier("Name")
            ExactField(name: "Username", text: item.username).typing(.email)
            ExactField(name: "Password", text: item.password).monospaced()
            Button("Generate a password") { make(phrase: false) }
            Button("Generate a pass phrase") { make(phrase: true) }
        }
        Section { FolderPicker(folder: item.folder) }
        Section {
            ForEach(item.wrappedValue.places, id: \.self) { place in
                Removable { item.wrappedValue.places.removeAll { $0 == place } } content: { PlaceLabel(place: place) }
            }
            .onDelete { item.wrappedValue.places.remove(atOffsets: $0) }
            ExactField(name: "Add website", text: $address, prompt: "example.com").typing(.address)
            if !address.isEmpty { Toggle("This address only, not its subdomains", isOn: $exact) }
        } header: {
            Text("Websites and apps")
        } footer: {
            Text("To add an app, fill this login in it: Obscura offers to remember it.")
        }
        Section {
            ForEach(item.wrappedValue.totp, id: \.self) { t in
                Removable { item.wrappedValue.totp.removeAll { $0 == t } } content: {
                    LabeledContent("One-time code", value: t["issuer"]?.text ?? "")
                }
            }
            .onDelete { item.wrappedValue.totp.remove(atOffsets: $0) }
            ForEach(item.wrappedValue.passkeys, id: \.self) { p in
                Removable { item.wrappedValue.passkeys.removeAll { $0 == p } } content: {
                    LabeledContent(p["replaced"] == nil ? "Passkey" : "Older passkey", value: p["rp_id"]?.text ?? "")
                }
            }
            .onDelete { item.wrappedValue.passkeys.remove(atOffsets: $0) }
            ExactField(name: "Add code", text: $secret, prompt: "Secret or otpauth://")
        } header: {
            Text("One-time codes and passkeys")
        } footer: {
            #if os(iOS)
            Text("Swipe left on one to remove it.")
            #endif
        }
        Section("Notes") { TextField("Notes", text: item.notes, axis: .vertical).lineLimit(2...) }
        if let id { Section { DeleteButton(ids: [id]) { model.path = [] } } }
    }

    private func make(phrase: Bool) {
        Task {
            do {
                item?.password = try generate(recipe: await model.keeper.recipe(), phrase: phrase)
                changed = true
            } catch { problem = Problem.words(for: error) }
        }
    }

    private func save() async throws {
        guard var new = item else { return }
        if !address.isEmpty { new.places.append(try JSON(parsing: website(address: address, exact: exact))) }
        if !secret.isEmpty { new.totp.append(try JSON(parsing: totp(text: secret))) }
        let saved = try await model.keeper.save(id, new)
        model.path = [.item(saved)]
        await model.changed()
    }
}
