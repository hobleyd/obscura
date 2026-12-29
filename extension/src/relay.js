// Passes passkey requests between page.js, which runs among the page's own
// scripts, and background.js. Trusts nothing from the page: background.js
// learns who is asking from the browser.
(() => {
  const ext = globalThis.browser ?? globalThis.chrome;

  function listen(event) {
    if (event.source !== window || event.data !== "obscura-passkeys" || !event.ports[0]) return;
    // The first is page.js's, sent before the page has run anything.
    window.removeEventListener("message", listen, true);
    event.stopImmediatePropagation();
    const page = event.ports[0];
    page.onmessage = ({ data }) => ask(page, data);
  }
  window.addEventListener("message", listen, true);

  const open = new Map();

  function ask(page, { id, kind, options }) {
    if (kind === "abandon") return open.get(id)?.();
    const answer = (message) => page.postMessage({ id, ...message });
    // No one has touched this page: a prompt would be a nuisance, not a wish.
    if (kind !== "available" && navigator.userActivation && !navigator.userActivation.hasBeenActive) {
      return answer({ browser: true });
    }
    let port;
    try {
      port = ext.runtime.connect({ name: "passkey" });
    } catch {
      return answer({ browser: true }); // the extension was updated or removed
    }
    const ping = setInterval(() => port.postMessage({ ping: true }), 15000);
    let answered = false;
    const end = () => {
      clearInterval(ping);
      open.delete(id);
    };
    // Disconnecting tells background.js to close its window.
    open.set(id, () => (end(), port.disconnect()));
    port.onDisconnect.addListener(() => {
      end();
      if (!answered) answer({ browser: true });
    });
    port.onMessage.addListener(({ id: _, ...message }) => {
      answered = true;
      end();
      answer(message);
      port.disconnect();
    });
    port.postMessage({ kind, options });
  }
})();
