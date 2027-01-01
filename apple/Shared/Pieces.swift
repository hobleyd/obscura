import SwiftUI

extension Color {
    #if os(macOS)
    static let obscura = Color(nsColor: NSColor(name: nil) {
        $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            ? NSColor(red: 0.50, green: 0.82, blue: 0.75, alpha: 1) : NSColor(red: 0.12, green: 0.36, blue: 0.32, alpha: 1)
    })
    #else
    static let obscura = Color(uiColor: UIColor {
        $0.userInterfaceStyle == .dark
            ? UIColor(red: 0.50, green: 0.82, blue: 0.75, alpha: 1) : UIColor(red: 0.12, green: 0.36, blue: 0.32, alpha: 1)
    })
    #endif
}

/// Runs one thing at a time, and says what went wrong.
struct TaskButton<Label: View>: View {
    var role: ButtonRole?
    @Binding var problem: String?
    var run: () async throws -> Void
    @ViewBuilder var label: () -> Label
    @State private var busy = false

    var body: some View {
        Button(role: role) {
            busy = true
            problem = nil
            Task {
                do { try await run() } catch { problem = Problem.words(for: error) }
                busy = false
            }
        } label: {
            if busy { ProgressView() } else { label() }
        }
        .disabled(busy)
    }
}

extension TaskButton where Label == Text {
    init(_ title: String, role: ButtonRole? = nil, problem: Binding<String?>, run: @escaping () async throws -> Void) {
        self.init(role: role, problem: problem, run: run) { Text(title) }
    }
}

/// Why something didn't work, as the first row of a form.
struct ProblemRow: View {
    var problem: String?
    var body: some View {
        if let problem {
            Label(problem, systemImage: "exclamationmark.triangle")
                .foregroundStyle(.red)
                .accessibilityIdentifier("problem")
        }
    }
}

struct RowLabel: View {
    var row: Row
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(row.name)
            Text(row.detail).font(.subheadline).foregroundStyle(.secondary)
        }
        .lineLimit(1)
    }
}

/// Face ID first, then the master password.
struct UnlockView: View {
    var keeper: Keeper
    /// Face ID without a tap, once this is true. The app locks while it's in the
    /// background, where iOS can't ask.
    var eager = true
    var opened: () async -> Void
    @State private var password = ""
    @State private var problem: String?
    /// The keys were changed on another device, and the password isn't enough.
    @State private var needsKit = false
    @State private var secret = ""
    @State private var asked = false
    /// A second request would get in the way of the first.
    @State private var asking = false

    var body: some View {
        Form {
            Section {
                ProblemRow(problem: problem)
                SecureField("Master password", text: $password)
                    .textContentType(.password)
                    .submitLabel(.go)
                    .accessibilityIdentifier("master")
                if needsKit {
                    TextField("Secret key, from the new emergency kit", text: $secret)
                        .autocorrectionDisabled()
                        .typing(.capitals)
                }
                TaskButton("Unlock", problem: $problem) {
                    do {
                        if needsKit, !secret.isEmpty {
                            _ = try await keeper.renew(password: password, secretKey: secret)
                        } else {
                            try await keeper.unlock(password: password)
                        }
                    } catch Problem.changed {
                        needsKit = true
                        throw Problem.changed
                    }
                    (password, secret, needsKit) = ("", "", false)
                    await opened()
                }
                .disabled(password.isEmpty)
                .keyboardShortcut(.defaultAction)
            } footer: {
                Text("It's also needed after a restart and every 14 days.")
            }
            Section {
                TaskButton("Use \(biometry)", problem: $problem) { try await quickly() }
                    .disabled(asking)
            }
        }
        .onChange(of: eager, initial: true) {
            guard eager, !asked else { return }
            asked = true
            // Not `.task(id:)`: Face ID's own prompt changes `eager`, which would cancel it.
            Task { do { try await quickly() } catch { problem = Problem.words(for: error) } }
        }
    }

    private func quickly() async throws {
        guard !asking else { return }
        asking = true
        defer { asking = false }
        if try await keeper.unlockQuickly() { await opened() }
    }
}

/// Shown when a login is used somewhere it isn't saved for.
struct OfferView: View {
    var title: String
    /// Nil if iOS didn't say where.
    var proposal: Proposal?
    var add: () async throws -> Void
    var once: () async throws -> Void
    @State private var problem: String?

    var body: some View {
        Form {
            ProblemRow(problem: problem)
            if let proposal {
                Section {
                    Text(proposal.display).font(.headline.monospaced()).textSelection(.enabled)
                    ForEach(proposal.warnings, id: \.self) {
                        Label($0.words, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    }
                } header: {
                    Text("\(title) isn't saved for")
                } footer: {
                    Text("Add it only if you know it uses the same login.")
                }
                Section {
                    TaskButton("Add and fill", problem: $problem, run: add)
                    TaskButton("Fill just this once", problem: $problem, run: once)
                }
            } else {
                Section {
                    TaskButton("Fill anyway", problem: $problem, run: once)
                } footer: {
                    Text("\(systemName) didn't say which app or website is asking, so Obscura can't check that it's the right one.")
                }
            }
        }
        .navigationTitle("Different place")
        .inlineTitle()
    }
}
