import SwiftUI

@main
struct ObscuraMacApp: App {
    @State private var model = Model()

    var body: some Scene {
        // The only window: closing it quits, and the keys go with it.
        Window("Obscura", id: "main") {
            RootView()
                .environment(model)
                .tint(.obscura)
                .formStyle(.grouped)
                .frame(minWidth: 720, minHeight: 480)
                .task { await model.watch() }
        }
        .defaultSize(width: 920, height: 640)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Item") { model.go(.edit(nil)) }.keyboardShortcut("n").disabled(!model.unlocked)
            }
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { model.go(.settings) }.keyboardShortcut(",").disabled(!model.unlocked)
                Button("Lock Now") { Task { await model.lock() } }.keyboardShortcut("l").disabled(!model.unlocked)
            }
        }
    }
}

struct RootView: View {
    @Environment(Model.self) private var model

    var body: some View {
        switch model.stage {
        case .new:
            NavigationStack { WelcomeView() }
        case .kit(let kit):
            NavigationStack { KitView(kit: kit, first: true) }
        case .ready:
            ZStack {
                // Kept while it's locked, for an edit that isn't finished.
                MainView()
                    .opacity(model.unlocked ? 1 : 0)
                    .disabled(!model.unlocked)
                    .accessibilityHidden(!model.unlocked)
                if !model.unlocked {
                    UnlockView(keeper: model.keeper, eager: !model.resting) { await model.opened() }
                        .frame(maxWidth: 460)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(.background)
                }
            }
        }
    }
}

/// The items on the left, and whichever page was chosen beside them.
struct MainView: View {
    @Environment(Model.self) private var model

    var body: some View {
        NavigationSplitView {
            SidebarView().navigationSplitViewColumnWidth(min: 220, ideal: 270)
        } detail: {
            NavigationStack(path: rest) {
                Group {
                    if let page = model.path.first {
                        PageView(page: page).id(page)
                    } else {
                        ContentUnavailableView("Choose an item", systemImage: "key")
                    }
                }
                .navigationDestination(for: Page.self) { PageView(page: $0).id($0) }
            }
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    if model.unlocked {
                        Button("Add", systemImage: "plus") { model.go(.edit(nil)) }
                        if !model.rows.isEmpty {
                            Button("Organise", systemImage: "folder.badge.gearshape") { model.go(.organise) }
                        }
                        Button("Settings", systemImage: "gearshape") { model.go(.settings) }
                    }
                }
            }
        }
        .confirmationDialog(
            "Discard your changes?", isPresented: Binding { model.wanted != nil } set: { if !$0 { model.wanted = nil } },
            titleVisibility: .visible, presenting: model.wanted
        ) { page in
            Button("Discard changes", role: .destructive) { model.discard(for: page) }
            Button("Keep editing", role: .cancel) {}
        }
    }

    /// The first page is the one the sidebar chose; going back stops there.
    private var rest: Binding<[Page]> {
        Binding { Array(model.path.dropFirst()) } set: { model.path = Array(model.path.prefix(1)) + $0 }
    }
}

struct SidebarView: View {
    @Environment(Model.self) private var model
    /// The folders showing what's in them; "" is for what's in none.
    @State private var open: Set<String> = []

    var body: some View {
        @Bindable var model = model
        List(selection: chosen) {
            StatusRow()
            ForEach(model.newcomers) { NewcomerRow(device: $0) }
            if model.search.isEmpty {
                let folders = model.folders
                let loose = model.rows.filter(\.folder.isEmpty)
                ForEach(folders, id: \.name) { category($0.name, $0.rows) }
                if folders.isEmpty {
                    ForEach(loose) { RowLabel(row: $0) }
                } else if !loose.isEmpty {
                    category("", loose)
                }
            } else {
                ForEach(model.rows) { RowLabel(row: $0) }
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
        .searchable(text: $model.search, placement: .sidebar)
        .task(id: model.search) { await model.reload() }
        .navigationTitle("Obscura")
    }

    /// A folder, and what's in it once it's clicked.
    @ViewBuilder private func category(_ name: String, _ rows: [Row]) -> some View {
        let shown = open.contains(name)
        HStack {
            Button {
                withAnimation { open.formSymmetricDifference([name]) }
            } label: {
                HStack {
                    Image(systemName: "chevron.right").imageScale(.small).foregroundStyle(.secondary)
                        .rotationEffect(.degrees(shown ? 90 : 0))
                    Text(name.isEmpty ? "No folder" : name).fontWeight(.medium)
                    Spacer()
                    Text(rows.count, format: .number).foregroundStyle(.secondary)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(name.isEmpty ? "No folder" : name)
            .accessibilityValue("\(rows.count) items, \(shown ? "open" : "closed")")
            if !name.isEmpty {
                Button("Change \(name)", systemImage: "ellipsis.circle") { model.go(.folder(name)) }
                    .labelStyle(.iconOnly).buttonStyle(.borderless)
            }
        }
        .contextMenu { if !name.isEmpty { Button("Rename or remove…") { model.go(.folder(name)) } } }
        .selectionDisabled()
        if shown { ForEach(rows) { RowLabel(row: $0).padding(.leading, 16).tag($0.id) } }
    }

    private var chosen: Binding<String?> {
        Binding {
            switch model.path.first {
            case .item(let id): id
            case .edit(let id): id
            default: nil
            }
        } set: { id in
            if let id { model.go(.item(id)) }
        }
    }
}
