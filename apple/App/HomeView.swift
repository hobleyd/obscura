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
        .navigationDestination(for: Page.self) { PageView(page: $0) }
    }
}
