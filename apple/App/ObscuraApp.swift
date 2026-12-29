import SwiftUI

@main
struct ObscuraApp: App {
    @State private var model = Model()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .tint(.obscura)
                .onChange(of: phase, initial: true) { _, new in model.phaseChanged(to: new) }
        }
    }
}

struct RootView: View {
    @Environment(Model.self) private var model
    @Environment(\.scenePhase) private var phase

    var body: some View {
        @Bindable var model = model
        ZStack {
            switch model.stage {
            case .new:
                NavigationStack { WelcomeView() }
            case .kit(let kit):
                NavigationStack { KitView(kit: kit, first: true) }
            case .ready:
                NavigationStack(path: $model.path) { HomeView() }
                    .accessibilityHidden(!model.unlocked)
            }
            // Everything is pushed rather than presented, so this covers it all.
            if model.stage == .ready, !model.unlocked {
                NavigationStack {
                    UnlockView(keeper: model.keeper, eager: phase == .active) { await model.opened() }
                        .navigationTitle("Obscura")
                }
            }
            // For the app switcher's picture.
            if phase != .active, model.stage != .new {
                Color(uiColor: .systemBackground).ignoresSafeArea()
                Image(systemName: "lock.fill").font(.largeTitle).foregroundStyle(.tint)
            }
        }
    }
}
