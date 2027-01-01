import AuthenticationServices
import SwiftUI

struct AskView: View {
    var ask: Ask
    var keeper: Keeper
    /// Lives as long as the request.
    unowned var provider: CredentialProviderViewController
    @State private var unlocked = false
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            Group {
                if case .welcome = ask {
                    welcome
                } else if !keeper.isSetUp {
                    ContentUnavailableView("Set up Obscura first", systemImage: "key", description: Text("Open the Obscura app, then come back."))
                } else if !unlocked {
                    UnlockView(keeper: keeper) {
                        unlocked = true
                        await answer()
                    }
                } else {
                    content
                }
            }
            .navigationTitle("Obscura")
            .inlineTitle()
            #if os(iOS)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { provider.cancel(.userCanceled) } }
            }
            #endif
        }
        #if os(macOS)
        // A sheet in another app's window has no toolbar.
        .safeAreaInset(edge: .bottom) {
            HStack {
                Label("Obscura", systemImage: "key").foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") { provider.cancel(.userCanceled) }.keyboardShortcut(.cancelAction)
            }
            .padding()
            .background(.bar)
        }
        #endif
    }

    private var welcome: some View {
        ContentUnavailableView {
            Label("AutoFill is on", systemImage: "checkmark.circle")
        } description: {
            Text("Obscura can now fill passwords, codes and passkeys.")
        } actions: {
            Button("Done") { provider.finishConfiguring() }.buttonStyle(.borderedProminent)
        }
    }

    @ViewBuilder private var content: some View {
        switch ask {
        case .choose(let places, let site): ChooseView(places: places, site: site, codes: false, keeper: keeper, provider: provider)
        case .chooseCode(let places): ChooseView(places: places, site: nil, codes: true, keeper: keeper, provider: provider)
        case .register(let ask): RegisterView(ask: ask, keeper: keeper, provider: provider)
        case .save(let ask): SaveView(ask: ask, keeper: keeper, provider: provider)
        default: Form { if let problem { ProblemRow(problem: problem) } else { ProgressView() } }
        }
    }

    /// Requests with nothing left to decide.
    private func answer() async {
        do {
            switch ask {
            case .password(let id):
                let item = try await keeper.item(id)
                provider.finish(user: item.username, password: item.password)
            case .code(let id):
                guard let code = try await keeper.codes(id).first else { throw Problem("That item has no code.") }
                provider.finish(code: code.code)
            case .passkey(let ask, let credential):
                let id = credential.base64url
                provider.finish(ask, credential: id, try await keeper.usePasskey(ask.site, id, hash: ask.hash))
            default: break
            }
        } catch { problem = Problem.words(for: error) }
    }
}

/// After a change made here. The app may not be opened for days, so the server
/// gets a few seconds to hear of it now; if not, it goes from the app later.
@MainActor private func share(_ keeper: Keeper) async {
    await Suggestions.update(from: keeper)
    let sync = Task { await keeper.sync() }
    await withTaskGroup(of: Void.self) { group in
        group.addTask { await sync.value }
        group.addTask { try? await Task.sleep(for: .seconds(4)) }
        await group.next()
        group.cancelAll()
        sync.cancel()
    }
}

struct ChooseView: View {
    var places: [String]
    var site: PasskeyAsk?
    var codes: Bool
    var keeper: Keeper
    unowned var provider: CredentialProviderViewController
    @State private var passkeys: [Choice] = []
    @State private var here: [Row] = []
    @State private var others: [Row] = []
    @State private var search = ""
    @State private var problem: String?
    @State private var offer: Offer?

    struct Offer: Hashable { var row: Row; var proposal: Proposal? }

    var body: some View {
        List {
            #if os(macOS)
            TextField("Search", text: $search, prompt: Text("Search")).textFieldStyle(.roundedBorder).labelsHidden()
            #endif
            ProblemRow(problem: problem)
            if !passkeys.isEmpty {
                Section("Passkeys") {
                    ForEach(passkeys, id: \.self) { p in
                        TaskButton(problem: $problem) {
                            guard let site else { return }
                            provider.finish(site, credential: p.credential_id, try await keeper.usePasskey(site.site, p.credential_id, hash: site.hash))
                        } label: {
                            VStack(alignment: .leading) {
                                Text(p.user_name.isEmpty ? p.title : p.user_name)
                                Text(p.title).font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            if !here.isEmpty { Section("For this") { ForEach(here, content: button) } }
            if !others.isEmpty { Section(here.isEmpty ? "All items" : "Everything else") { ForEach(others, content: button) } }
        }
        .overlay {
            if passkeys.isEmpty, here.isEmpty, others.isEmpty, problem == nil {
                ContentUnavailableView(codes ? "No codes" : "No logins", systemImage: "key")
            }
        }
        #if os(iOS)
        .searchable(text: $search)
        #endif
        .task(id: search) { do { try await load() } catch { problem = Problem.words(for: error) } }
        .navigationDestination(item: $offer) { offer in
            OfferView(title: offer.row.name, proposal: offer.proposal) {
                if let place = places.first { try await keeper.associate(offer.row.id, place) }
                await share(keeper)
                try await fill(offer.row.id)
            } once: {
                try await fill(offer.row.id)
            }
        }
    }

    private func button(_ row: Row) -> some View {
        TaskButton(problem: $problem) {
            if row.matches == 2 { return try await fill(row.id) }
            var proposal: Proposal?
            if let place = places.first { proposal = try await keeper.propose(row.id, place) }
            offer = Offer(row: row, proposal: proposal)
        } label: {
            RowLabel(row: row)
        }
        .tint(.primary)
    }

    private func load() async throws {
        if let site { passkeys = try await keeper.passkeys(for: site.site, allowed: site.allowed) }
        var best: [String: Row] = [:]
        var order: [String] = []
        // First without a place, for the order: one place's has its own logins on top.
        for place in [""] + places {
            for row in try await keeper.list(at: place, search: search) where codes ? row.totp : row.password {
                if best[row.id] == nil { order.append(row.id) }
                if row.matches >= best[row.id]?.matches ?? 0 { best[row.id] = row }
            }
        }
        let rows = order.compactMap { best[$0] }
        here = rows.filter { $0.matches == 2 }
        others = rows.filter { $0.matches != 2 }
    }

    private func fill(_ id: String) async throws {
        if codes {
            guard let code = try await keeper.codes(id).first else { throw Problem("That item has no code.") }
            return provider.finish(code: code.code)
        }
        let item = try await keeper.item(id)
        provider.finish(user: item.username, password: item.password)
    }
}

struct RegisterView: View {
    var ask: NewPasskeyAsk
    var keeper: Keeper
    unowned var provider: CredentialProviderViewController
    @State private var homes: [Row] = []
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section {
                Text(ask.site).font(.headline.monospaced())
                if !ask.name.isEmpty { LabeledContent("Account", value: ask.name) }
            } header: {
                Text("Save a passkey for")
            }
            Section {
                ForEach(homes) { home in
                    TaskButton(problem: $problem) { try await save(into: home.id) } label: {
                        VStack(alignment: .leading) {
                            Text("Save in \(home.name)")
                            Text(home.detail).font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                }
                TaskButton("Save as a new item", problem: $problem) { try await save(into: nil) }
            }
        }
        .task {
            do {
                if !ask.excluded.isEmpty, try await !keeper.passkeys(for: ask.site, allowed: ask.excluded).isEmpty {
                    return provider.cancel(.matchedExcludedCredential)
                }
                homes = try await keeper.list(at: "https://\(ask.site)").filter { $0.matches == 2 }
            } catch { problem = Problem.words(for: error) }
        }
    }

    private func save(into item: String?) async throws {
        let made = try await keeper.createPasskey(ask.site, user: ask.user, name: ask.name, into: item)
        await share(keeper)
        provider.finish(ask, made)
    }
}

struct SaveView: View {
    var ask: SaveAsk
    var keeper: Keeper
    unowned var provider: CredentialProviderViewController
    @State private var same: [Row] = []
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            Section("Save this login") {
                LabeledContent("For", value: ask.display)
                LabeledContent("Username", value: ask.user)
                LabeledContent("Password", value: "••••••••••")
            }
            Section {
                ForEach(same) { row in
                    TaskButton("Update \(row.name)", problem: $problem) { try await save(over: row.id) }
                }
                TaskButton("Save as a new item", problem: $problem) { try await save(over: nil) }
            }
        }
        .task {
            let rows = (try? await keeper.list(at: ask.place)) ?? []
            same = rows.filter { $0.matches == 2 && $0.username.lowercased() == ask.user.lowercased() }
        }
    }

    private func save(over id: String?) async throws {
        var item = Item()
        if let id {
            item = try await keeper.item(id)
        } else {
            (item.title, item.username) = (ask.title, ask.user)
            if !ask.place.hasPrefix("ios:") {
                item.places = [try JSON(parsing: website(address: ask.place, exact: false))]
            }
        }
        item.password = ask.password
        let saved = try await keeper.save(id, item)
        if id == nil, ask.place.hasPrefix("ios:") { try await keeper.associate(saved, ask.place) }
        await share(keeper)
        provider.finishSaving()
    }
}
