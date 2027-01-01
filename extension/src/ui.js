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

export function field(label, props) {
  const input = h("input", { autocomplete: "off", spellcheck: false, ...props });
  if (props.type !== "password") return h("label", label, input);
  input.ariaLabel = label; // or the eye's name would be part of it
  return h("label", label, h("span.secret", input, eye(input)));
}

/// Lines in a 24 by 24 box.
function icon(...shapes) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const d of shapes) {
    const path = document.createElementNS(svg.namespaceURI, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

export const pencil = (name, onclick) =>
  h("button.plain.icon", { type: "button", title: name, ariaLabel: name, onclick }, icon("M4 20l1-4L16.5 4.5a2.1 2.1 0 0 1 3 3L8 19l-4 1z", "M14.5 6.5l3 3"));

/// Shows what's typed in a password box, until pressed again.
function eye(input) {
  const open = ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z", "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z"];
  const button = h("button.plain.icon.eye", { type: "button" });
  const set = (shown) => {
    input.type = shown ? "text" : "password";
    button.title = button.ariaLabel = shown ? "Hide password" : "Show password";
    button.replaceChildren(icon(...open, ...(shown ? ["M4 4l16 16"] : [])));
  };
  button.onclick = () => {
    const { selectionStart, selectionEnd } = input;
    set(input.type === "password");
    input.focus();
    input.setSelectionRange(selectionStart, selectionEnd);
  };
  set(false);
  return button;
}

export const password = (label = "Master password", name = "password") =>
  field(label, { type: "password", name, required: true, autofocus: true });

export function toast(text) {
  document.querySelector(".toast")?.remove();
  const el = h("div.toast", { role: "status" }, text);
  document.body.append(el);
  setTimeout(() => el.remove(), 1800);
}
