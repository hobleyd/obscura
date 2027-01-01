import SwiftUI

struct RowLinks: View {
    var rows: [Row]
    var body: some View {
        ForEach(rows) { row in NavigationLink(value: Page.item(row.id)) { RowLabel(row: row) } }
    }
}

struct FolderView: View {
    @Environment(Model.self) private var model
    var name: String
    @State private var renaming = false
    @State private var removing = false
    @State private var new = ""
    @State private var problem: String?

    var body: some View {
        Rows {
            ProblemRow(problem: problem)
            RowLinks(rows: model.rows.filter { $0.folder == name })
        }
        .navigationTitle(name)
        .toolbar {
            Menu("Folder", systemImage: "ellipsis.circle") {
                Button("Rename", systemImage: "pencil") { (new, renaming) = (name, true) }
                Button("Remove folder", systemImage: "folder.badge.minus", role: .destructive) { removing = true }
            }
        }
        .alert("Rename folder", isPresented: $renaming) {
            TextField("Name", text: $new)
            Button("Rename") { rename(to: new) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("If there's a folder with that name already, the two become one.")
        }
        .confirmationDialog("Remove this folder? What's in it is kept.", isPresented: $removing, titleVisibility: .visible) {
            Button("Remove folder", role: .destructive) { rename(to: "") }
        }
    }

    private func rename(to new: String) {
        // Left empty by mistake.
        if new.trimmingCharacters(in: .whitespaces).isEmpty, !removing, renaming { return }
        Task {
            do {
                try await model.keeper.renameFolder(name, to: new)
                model.path = []
                await model.changed()
            } catch { problem = Problem.words(for: error) }
        }
    }
}

/// Chooses a folder, or names a new one.
struct FolderPicker: View {
    @Environment(Model.self) private var model
    @Binding var folder: String
    @State private var folders: [Folder] = []
    @State private var naming = false

    private enum Pick: Hashable { case none, new, named(String) }

    var body: some View {
        Picker("Folder", selection: pick) {
            Text("None").tag(Pick.none)
            // What's there already shows before the rest have been read.
            if !folder.isEmpty, !naming, !folders.contains(where: { $0.name == folder }) { Text(folder).tag(Pick.named(folder)) }
            ForEach(folders, id: \.self) { Text($0.name).tag(Pick.named($0.name)) }
            Text("New folder…").tag(Pick.new)
        }
        .task { folders = (try? await model.keeper.folders()) ?? [] }
        if naming { TextField("New folder's name", text: $folder) }
    }

    private var pick: Binding<Pick> {
        Binding { naming ? .new : folder.isEmpty ? .none : .named(folder) } set: { new in
            naming = new == .new
            if case .named(let name) = new { folder = name } else { folder = "" }
        }
    }
}

#if os(macOS)
private let chooseWords = "Choose items to move them to a folder, or delete them. Hold ⌘ or ⇧ to choose several."
#else
private let chooseWords = "Tick items to move them to a folder, or delete them."
#endif

/// Many at once.
struct OrganiseView: View {
    @Environment(Model.self) private var model
    @State private var rows: [Row] = []
    @State private var search = ""
    @State private var chosen: Set<String> = []
    @State private var folder = ""
    @State private var problem: String?

    var body: some View {
        List(selection: $chosen) {
            // What's left to do comes first.
            ForEach(groups, id: \.0) { name, rows in
                Section(name.isEmpty ? "No folder" : name) { ForEach(rows) { RowLabel(row: $0) } }
            }
        }
        .choosingSeveral()
        .searchable(text: $search)
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading) {
                ProblemRow(problem: problem)
                if chosen.isEmpty {
                    Text(chooseWords).foregroundStyle(.secondary)
                } else {
                    FolderPicker(folder: $folder)
                    TaskButton(folder.isEmpty ? "Take \(chosen.count) out of folders" : "Move \(chosen.count) to \(folder)", problem: $problem) {
                        try await model.keeper.file(Array(chosen), in: folder)
                        chosen = []
                        try await load()
                        await model.changed()
                    }
                    .buttonStyle(.borderedProminent)
                    DeleteButton(ids: Array(chosen)) {
                        chosen = []
                        try? await load()
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
            .background(.bar)
        }
        .navigationTitle("Organise")
        .inlineTitle()
        .task(id: search) { do { try await load() } catch { problem = Problem.words(for: error) } }
    }

    private var groups: [(String, [Row])] {
        Dictionary(grouping: rows, by: \.folder).map { ($0.key, $0.value) }
            .sorted { $0.0.localizedStandardCompare($1.0) == .orderedAscending }
    }

    private func load() async throws {
        rows = try await model.keeper.list(search: search)
        // Nothing that can't be seen is moved.
        chosen.formIntersection(rows.map(\.id))
    }
}
