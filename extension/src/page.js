// Runs among the page's own scripts, before them, so that
// navigator.credentials offers Obscura's passkeys. The page could undo or
// imitate all of this and gain nothing: background.js decides who is asking.
// Whatever Obscura doesn't handle goes to the browser as if this weren't here.
(() => {
  const container = navigator.credentials;
  if (!window.isSecureContext || !container || !window.PublicKeyCredential) return;

  const browser = { create: container.create.bind(container), get: container.get.bind(container) };
  const channel = new MessageChannel();
  const waiting = new Map();
  let last = 0;
  channel.port1.onmessage = ({ data }) => {
    waiting.get(data.id)?.(data);
    waiting.delete(data.id);
  };
  window.postMessage("obscura-passkeys", "*", [channel.port2]);

  const ask = (kind, options, signal) =>
    new Promise((resolve, reject) => {
      const id = ++last;
      waiting.set(id, resolve);
      channel.port1.postMessage({ id, kind, options });
      signal?.addEventListener("abort", () => {
        if (waiting.delete(id)) channel.port1.postMessage({ id, kind: "abandon" });
        reject(signal.reason);
      });
    });

  const encode = (source) => {
    const bytes = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  };
  const decode = (text) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0)).buffer;
  const ids = (list) => (list ?? []).filter((c) => c.type === "public-key").map((c) => encode(c.id));

  /// An object that passes for the browser's own.
  const dress = (prototype, values) =>
    Object.create(
      prototype,
      Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { value, enumerable: true }])),
    );

  function credential(answer, response, prototype, extensions) {
    const json = {
      id: answer.credentialId,
      rawId: answer.credentialId,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: extensions,
      response: response.json,
    };
    return dress(PublicKeyCredential.prototype, {
      id: answer.credentialId,
      rawId: decode(answer.credentialId),
      type: "public-key",
      authenticatorAttachment: "platform",
      response: dress(prototype, response.values),
      getClientExtensionResults: () => ({ ...extensions }),
      toJSON: () => structuredClone(json),
    });
  }

  /// Obscura's answer, or null for the browser to deal with it.
  async function settle(kind, options, signal) {
    signal?.throwIfAborted();
    const answer = await ask(kind, options, signal);
    if (answer.cancelled) throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
    if (answer.exists) throw new DOMException("A passkey for this account already exists.", "InvalidStateError");
    return answer.credential ?? null;
  }

  async function create(options) {
    const wanted = options?.publicKey;
    if (!wanted?.user || !wanted.pubKeyCredParams) return browser.create(options);
    const kinds = wanted.pubKeyCredParams;
    const selection = wanted.authenticatorSelection ?? {};
    if ((kinds.length && !kinds.some((k) => k.alg === -7)) || selection.authenticatorAttachment === "cross-platform") {
      return browser.create(options);
    }
    const answer = await settle(
      "create",
      {
        rpId: wanted.rp?.id ?? location.hostname,
        rpName: String(wanted.rp?.name ?? ""),
        userId: encode(wanted.user.id),
        userName: String(wanted.user.name ?? ""),
        displayName: String(wanted.user.displayName ?? ""),
        challenge: encode(wanted.challenge),
        excluded: ids(wanted.excludeCredentials),
        verification: selection.userVerification ?? "preferred",
      },
      options.signal,
    );
    if (!answer) return browser.create(options);
    const transports = ["hybrid", "internal"];
    const response = {
      values: {
        clientDataJSON: decode(answer.clientDataJSON),
        attestationObject: decode(answer.attestationObject),
        getAuthenticatorData: () => decode(answer.authenticatorData),
        getPublicKey: () => decode(answer.publicKey),
        getPublicKeyAlgorithm: () => -7,
        getTransports: () => [...transports],
      },
      json: {
        clientDataJSON: answer.clientDataJSON,
        attestationObject: answer.attestationObject,
        authenticatorData: answer.authenticatorData,
        publicKey: answer.publicKey,
        publicKeyAlgorithm: -7,
        transports,
      },
    };
    const extensions = wanted.extensions?.credProps ? { credProps: { rk: true } } : {};
    return credential(answer, response, AuthenticatorAttestationResponse.prototype, extensions);
  }

  async function get(options) {
    const wanted = options?.publicKey;
    // "conditional" is the browser's own autofill list, which can't be joined.
    if (!wanted?.challenge || (options.mediation && !["optional", "required"].includes(options.mediation))) {
      return browser.get(options);
    }
    const answer = await settle(
      "get",
      {
        rpId: wanted.rpId ?? location.hostname,
        challenge: encode(wanted.challenge),
        allowed: ids(wanted.allowCredentials),
        verification: wanted.userVerification ?? "preferred",
      },
      options.signal,
    );
    if (!answer) return browser.get(options);
    const response = {
      values: {
        clientDataJSON: decode(answer.clientDataJSON),
        authenticatorData: decode(answer.authenticatorData),
        signature: decode(answer.signature),
        userHandle: decode(answer.userHandle),
      },
      json: {
        clientDataJSON: answer.clientDataJSON,
        authenticatorData: answer.authenticatorData,
        signature: answer.signature,
        userHandle: answer.userHandle,
      },
    };
    return credential(answer, response, AuthenticatorAssertionResponse.prototype, {});
  }

  const replace = (target, name, value) => Object.defineProperty(target, name, { value, writable: true, configurable: true, enumerable: true });
  replace(container, "create", create);
  replace(container, "get", get);

  // Sites hide passkeys where the computer has no authenticator of its own.
  const has = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.bind(PublicKeyCredential);
  replace(PublicKeyCredential, "isUserVerifyingPlatformAuthenticatorAvailable", async () =>
    (await ask("available")).available ? true : (has?.() ?? false),
  );
})();
