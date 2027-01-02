// The window that asks before a passkey is made or used, or a login given to a
// server that asks for one itself.

import { ask as tell } from "./host.js";
import { action, attempt, form, h, password, send } from "./ui.js";

const id = new URLSearchParams(location.search).get("id");
const main = document.querySelector("main");
const host = (site) => new URL(site).host;

async function start() {
  const ask = await send("promptAbout", { id });
  const making = ask.kind === "create";
  const login = ask.kind === "login";
  const answer = (action, more = {}) => send("promptAnswer", { id, action, ...more });
  const others = h(
    "div.buttons",
    action("button.plain", login ? "Type it myself" : making ? "Save it somewhere else" : "Use a different passkey", () => answer("browser")),
    action("button.plain", "Cancel", () => answer("cancel")),
  );
  const draw = (title, ...content) => {
    main.replaceChildren(h("header", h("h1", title)), h("section", h("div.site", host(ask.site)), content, others));
    main.querySelector("[autofocus]")?.focus();
    settle();
  };

  if (ask.locked) {
    return draw(
      login ? "Sign in" : making ? "Save a passkey" : "Sign in with a passkey",
      h("p", "Unlock Obscura to continue."),
      form([password()], "Unlock", async (values) => {
        await send("unlock", values);
        await start();
      }),
    );
  }

  if (login) {
    return draw(
      "Sign in",
      ask.refused && h("p.error", "The site refused that login."),
      ask.site.startsWith("http:") && h("p.error", "This site isn't encrypted: others on the network could read what's sent."),
      ask.choices.length ? h("p", "This site asks for a login", ask.realm ? [" for ", h("strong", ask.realm)] : "", ". Send it one?") : h("p", "Obscura has no login for this site."),
      h("div.stack", ask.choices.map((c) => button(c.title || "Untitled", c.username, () => answer("ok", { item: c.id })))),
    );
  }

  const secret = ask.password ? password("This site needs your master password") : null;
  const go = (more) => () => {
    const typed = secret?.querySelector("input").value;
    if (secret && !typed) throw new Error("Enter your master password.");
    return answer("ok", { ...more, password: typed });
  };

  if (!making) {
    if (!ask.choices.length) return draw("Sign in with a passkey", h("p", "Obscura has no passkey for this site."));
    return draw(
      "Sign in with a passkey",
      secret,
      h("div.stack", ask.choices.map((c) => button(c.user_name || c.title, c.title, go({ item: c.item, credential: c.credential_id })))),
    );
  }

  if (ask.exists) {
    return draw(
      "Save a passkey",
      h("p", "Obscura already has a passkey for this account."),
      h("div.buttons", action("button.main", "OK", () => answer("exists"))),
    );
  }
  draw(
    "Save a passkey",
    h("p", "Save a passkey", ask.user ? [" for ", h("strong", ask.user)] : "", "?"),
    secret,
    h(
      "div.stack",
      ask.homes.map((home) => button(`Save in ${home.title}`, home.username, go({ item: home.id }))),
      button("Save as a new item", null, go({})),
    ),
  );
}

/// A page can time this window to appear under a click meant for the page, so
/// nothing can be pressed until it has been in view for a moment.
function settle() {
  const buttons = [...main.querySelectorAll("button")];
  for (const b of buttons) b.disabled = true;
  setTimeout(() => buttons.forEach((b) => (b.disabled = false)), 600);
}

function button(title, detail, run) {
  const el = h("button", { type: "button", onclick: () => attempt(el, run) }, h("strong", title), detail && h("div.quiet", detail));
  return el;
}

// The browser would unload background.js while someone decides, and give up.
setInterval(() => tell({ ping: true }).catch(() => {}), 15000);

start().catch((e) => main.replaceChildren(h("section", h("p.error", e.message))));
