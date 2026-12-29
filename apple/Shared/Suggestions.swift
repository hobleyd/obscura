import AuthenticationServices

/// What iOS shows above the keyboard: names and places, never a password.
enum Suggestions {
    static func update(from keeper: Keeper) async {
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled, let known = try? await keeper.identities() else { return }
        try? await store.replaceCredentialIdentities(known.compactMap(identity))
    }

    static func clear() async {
        try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }

    private static func identity(_ i: Identity) -> (any ASCredentialIdentity)? {
        if i.kind == "passkey" {
            guard let id = i.credential.flatMap(Data.init(base64url:)), let handle = i.handle.flatMap(Data.init(base64url:))
            else { return nil }
            return ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: i.at, userName: i.user, credentialID: id, userHandle: handle, recordIdentifier: i.item)
        }
        let type: ASCredentialServiceIdentifier.IdentifierType =
            switch i.place {
            case "app": .app
            case "url": .URL
            default: .domain
            }
        let service = ASCredentialServiceIdentifier(identifier: i.at, type: type)
        return i.kind == "code"
            ? ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: i.user, recordIdentifier: i.item)
            : ASPasswordCredentialIdentity(serviceIdentifier: service, user: i.user, recordIdentifier: i.item)
    }
}
