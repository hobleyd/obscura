// Shared by popup.js and prompt.js. Text only ever becomes text: nothing here
// or there parses HTML.

import { ask } from "./host.js";

const MESSAGES = {
  unreachable: "The server can't be reached. Check that you're on your home network or VPN.",
  bad_invite: "That invitation isn't valid. It may have been used already, or be over a week old.",
  not_found: "The server doesn't know that account.",
  sign_in_failed: "The server refused the sign-in.",
  slow_down: "Too many tries. Wait a minute and try again.",
  locked: "Obscura is locked.",
  account_changed: "Your master password or emergency kit was changed on another device.",
  "could not decrypt: wrong key, or the data was altered": "Wrong password.",
};

export async function send(command, args = {}) {
  const { value, error } = (await ask({ command, ...args })) ?? { error: "Obscura isn't responding" };
  if (error === undefined) return value;
  const failure = new Error(MESSAGES[error] ?? error[0].toUpperCase() + error.slice(1));
  failure.code = error;
  throw failure;
}

/// h("p.quiet", { onclick }, "text", child, null)
export function h(tag, ...parts) {
  const [name, ...classes] = tag.split(".");
  const el = document.createElement(name);
  if (classes.length) el.className = classes.join(" ");
  for (const part of parts.flat(Infinity)) {
    if (part === null || part === undefined || part === false) continue;
    if (typeof part === "object" && !(part instanceof Node)) {
      for (const [key, value] of Object.entries(part)) {
        if (key in el) el[key] = value;
        else el.setAttribute(key, value);
      }
    } else el.append(part);
  }
  return el;
}

/// A button that can't be pressed twice, and shows what went wrong above it.
export function action(tag, text, run) {
  const button = h(tag, { type: "button", onclick: () => attempt(button, run) }, text);
  return button;
}

export async function attempt(at, run) {
  const place = at.closest("form, section") ?? document.body;
  place.querySelector(".error")?.remove();
  at.disabled = true;
  try {
    await run();
  } catch (e) {
    if (place.isConnected) place.prepend(h("p.error", { role: "alert" }, e.message));
    else throw e;
  } finally {
    at.disabled = false;
  }
}

/// A form whose button does `run` with its named fields.
export function form(fields, text, run, ...after) {
  const button = h("button.main", { type: "submit" }, text);
  return h(
    "form",
    {
      onsubmit(event) {
        event.preventDefault();
        attempt(button, () => run(Object.fromEntries(new FormData(event.target))));
      },
    },
    fields,
    h("div.buttons", button, after),
  );
}

export const field = (label, props) => h("label", label, h("input", { autocomplete: "off", spellcheck: false, ...props }));

export const password = (label = "Master password", name = "password") =>
  field(label, { type: "password", name, required: true, autofocus: true });

export function toast(text) {
  document.querySelector(".toast")?.remove();
  const el = h("div.toast", { role: "status" }, text);
  document.body.append(el);
  setTimeout(() => el.remove(), 1800);
}
