import SwiftUI

// Where the iPhone and the Mac differ in ways that matter to both.

#if os(macOS)
import AppKit

let systemName = "macOS"
let biometry = "Touch ID"
@MainActor var deviceName: String { Host.current().localizedName ?? "Mac" }
#else
import UIKit

let systemName = "iOS"
let biometry = "Face ID"
@MainActor var deviceName: String { UIDevice.current.name }
#endif

/// What a field is for, where there's a keyboard on the screen to suit it.
enum Typing { case address, email, capitals, exactly }

extension View {
    @ViewBuilder func typing(_ what: Typing) -> some View {
        #if os(macOS)
        self
        #else
        switch what {
        case .address: keyboardType(.URL)
        case .email: keyboardType(.emailAddress)
        case .capitals: textInputAutocapitalization(.characters)
        case .exactly: textInputAutocapitalization(.never)
        }
        #endif
    }

    func inlineTitle() -> some View {
        #if os(macOS)
        self
        #else
        navigationBarTitleDisplayMode(.inline)
        #endif
    }

    /// For a page that's only there to be searched.
    func alwaysSearchable(_ text: Binding<String>) -> some View {
        #if os(macOS)
        searchable(text: text)
        #else
        searchable(text: text, placement: .navigationBarDrawer(displayMode: .always))
        #endif
    }

    /// Ticks beside the rows. A Mac's lists take several with ⌘ and ⇧.
    func choosingSeveral() -> some View {
        #if os(macOS)
        self
        #else
        environment(\.editMode, .constant(.active))
        #endif
    }
}

/// Groups of rows, as each system's own settings have them.
struct Rows<Content: View>: View {
    @ViewBuilder var content: () -> Content
    var body: some View {
        #if os(macOS)
        Form(content: content).formStyle(.grouped)
        #else
        List(content: content)
        #endif
    }
}

/// With a button to remove it on a Mac, where there's no swiping it away.
struct Removable<Content: View>: View {
    var remove: () -> Void
    @ViewBuilder var content: () -> Content
    var body: some View {
        #if os(macOS)
        HStack {
            content()
            Spacer()
            Button("Remove", systemImage: "minus.circle", action: remove).labelStyle(.iconOnly).buttonStyle(.borderless)
        }
        #else
        content()
        #endif
    }
}
