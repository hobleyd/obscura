import AuthenticationServices
import SwiftUI

/// What the system wants, in terms that can be passed around.
enum Ask {
    /// A login (or a passkey, if `site` is asking for one) chosen from a list.
    case choose(places: [String], site: PasskeyAsk?)
    case chooseCode(places: [String])
    /// One already chosen, above the keyboard.
    case password(item: String)
    case code(item: String)
    case passkey(PasskeyAsk, credential: Data)
    case register(NewPasskeyAsk)
    case save(SaveAsk)
    case welcome
}

struct PasskeyAsk: Sendable {
    var site: String
    var hash: Data
    var allowed: [Data] = []
}

struct NewPasskeyAsk: Sendable {
    var site: String
    var hash: Data
    var user: Data
    var name: String
    var excluded: [Data]
}

struct SaveAsk: Sendable {
    /// As `at` in Rust.
    var place: String
    var display: String
    var title: String
    var user: String
    var password: String
}

/// The system starts this for each request, in its own process. Every one needs
/// a face, a finger or the master password: nothing is given out in the background.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let keeper = Keeper(folder: Keychain.folder, secrets: Keychain())

    #if os(macOS)
    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 520))
        preferredContentSize = view.frame.size
    }
    #endif

    // ---- requests ----

    override func prepareCredentialList(for services: [ASCredentialServiceIdentifier]) {
        show(.choose(places: services.map(place), site: nil))
    }

    override func prepareCredentialList(
        for services: [ASCredentialServiceIdentifier], requestParameters p: ASPasskeyCredentialRequestParameters
    ) {
        let ask = PasskeyAsk(site: p.relyingPartyIdentifier, hash: p.clientDataHash, allowed: p.allowedCredentials)
        show(.choose(places: services.map(place), site: ask))
    }

    override func prepareOneTimeCodeCredentialList(for services: [ASCredentialServiceIdentifier]) {
        show(.chooseCode(places: services.map(place)))
    }

    override func provideCredentialWithoutUserInteraction(for request: any ASCredentialRequest) { cancel(.userInteractionRequired) }

    override func prepareInterfaceToProvideCredential(for request: any ASCredentialRequest) {
        let item = request.credentialIdentity.recordIdentifier ?? ""
        switch request {
        case let r as ASPasskeyCredentialRequest:
            guard let id = r.credentialIdentity as? ASPasskeyCredentialIdentity else { return cancel(.failed) }
            show(.passkey(PasskeyAsk(site: id.relyingPartyIdentifier, hash: r.clientDataHash), credential: id.credentialID))
        case is ASOneTimeCodeCredentialRequest: show(.code(item: item))
        default: show(.password(item: item))
        }
    }

    override func prepareInterface(forPasskeyRegistration request: any ASCredentialRequest) {
        guard let r = request as? ASPasskeyCredentialRequest, let id = r.credentialIdentity as? ASPasskeyCredentialIdentity,
            r.supportedAlgorithms.contains(.ES256)
        else { return cancel(.failed) }
        show(.register(NewPasskeyAsk(
            site: id.relyingPartyIdentifier, hash: r.clientDataHash, user: id.userHandle, name: id.userName,
            excluded: (r.excludedCredentials ?? []).map(\.credentialID))))
    }

    #if os(iOS) // a Mac has no such thing
    override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) { cancel(.userInteractionRequired) }

    override func prepareInterface(for request: ASSavePasswordRequest) {
        let service = request.serviceIdentifier
        let display = service.displayName ?? service.identifier
        show(.save(SaveAsk(
            place: place(service), display: display, title: request.title ?? display,
            user: request.credential.user, password: request.credential.password)))
    }
    #endif

    override func prepareInterfaceForExtensionConfiguration() { show(.welcome) }

    /// App IDs come from the system itself, so an app can't claim to be another.
    private func place(_ service: ASCredentialServiceIdentifier) -> String {
        switch service.type {
        case .app: "ios:\(service.identifier)"
        case .URL where service.identifier.contains("://"): service.identifier
        default: "https://\(service.identifier)"
        }
    }

    // ---- answers ----

    func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }

    func finish(user: String, password: String) {
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
    }

    func finish(code: String) { extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code)) }

    func finish(_ ask: PasskeyAsk, credential: String, _ a: Assertion) {
        guard let id = Data(base64url: credential), let handle = Data(base64url: a.userHandle) else { return cancel(.failed) }
        extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
            userHandle: handle, relyingParty: ask.site, signature: a.signature, clientDataHash: ask.hash,
            authenticatorData: a.authenticatorData, credentialID: id))
    }

    func finish(_ ask: NewPasskeyAsk, _ made: NewCredential) {
        guard let id = Data(base64url: made.credentialId) else { return cancel(.failed) }
        extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(
            relyingParty: ask.site, clientDataHash: ask.hash, credentialID: id, attestationObject: made.attestationObject))
    }

    func finishSaving() {
        #if os(iOS)
        extensionContext.completeSavePasswordRequest()
        #endif
    }
    func finishConfiguring() { extensionContext.completeExtensionConfigurationRequest() }

    // ---- drawing ----

    private func show(_ ask: Ask) {
        children.forEach { $0.view.removeFromSuperview(); $0.removeFromParent() }
        let asking = AskView(ask: ask, keeper: keeper, provider: self).tint(.obscura).formStyle(.grouped)
        #if os(macOS)
        let host = NSHostingController(rootView: asking)
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.width, .height]
        view.addSubview(host.view)
        #else
        let host = UIHostingController(rootView: asking)
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
        #endif
    }
}
