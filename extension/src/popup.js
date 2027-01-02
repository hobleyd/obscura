// The toolbar popup, the same thing in a tab for what needs more room or
// outlives a popup (setting up, importing), and the web app.

import { inTab, onChange, open, page, view, web } from "./host.js";
import { action, field, form, h, password, pencil, send, toast } from "./ui.js";

document.body.className = inTab ? "tab" : "popup";
const main = document.querySelector("main");

let timer;
let state;
let refresh = null; // redraws the list, while it's what is showing

async function show(title, back, tools, ...content) {
  clearInterval(timer);
  refresh = null;
  state = await send("state");
  main.replaceChildren(
    h(
      "header",
      back && h("button.plain", { type: "button", onclick: back, ariaLabel: "Back" }, "‹ Back"),
      h("h1", title),
      tools,
    ),
    h("div.status", state.unlocked && banner()),
    h("section", content),
  );
  main.querySelector("[autofocus]")?.focus();
}

function banner() {
  return [trouble(), ...state.newcomers.map(newcomer)].filter(Boolean);
}

/// Someone with the kit and the master password. Usually the person.
function newcomer(d) {
  return h(
    "p.banner",
    { role: "alert" },
    h("strong", d.name),
    ` signed in to your account on ${new Date(d.signed_in * 1000).toLocaleString()}. Was that you? `,
    action("button.plain", "Yes", async () => (await send("knowDevice", { device: d.id }), home())),
    h("button.plain.danger", { type: "button", onclick: () => shutOut(d) }, "No, shut it out"),
  );
}

function trouble() {
  const { status, unsent } = state;
  const waiting = unsent ? ` ${unsent} change${unsent > 1 ? "s" : ""} will be sent when it's back.` : "";
  if (status?.problem === "account_changed") {
    return h("p.banner", { role: "status" }, "Your master password or emergency kit was changed on another device, so this one has stopped syncing. ", h("button.plain", { type: "button", onclick: () => renew(home) }, "Continue"));
  }
  let text;
  if (status?.online === false) {
    const since = status.at ? ` from ${new Date(status.at * 1000).toLocaleString()}` : "";
    text = `The server can't be reached. You're using the copy saved here${since}.${waiting}`;
  } else if (status?.problem === "conflict") text = "An item was changed in two places. Look for “(conflicting copy)”.";
  else if (status?.problem) text = `Not syncing: ${status.problem}.${waiting}`;
  if (!text) return "";
  return h("p.banner", { role: "status" }, text, " ", action("button.plain", "Try now", async () => (await send("sync"), home())));
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text);
  toast(`${what} copied`);
}

async function start() {
  state = await send("state");
  if (!state.ready) return inTab ? welcome() : open("start");
  if (!state.unlocked) return unlock();
  if (view === "import") return importer();
  if (view === "password") return newPassword();
  if (view === "devices") return devices();
  return home();
}

// ---- setting up ----

function deviceName() {
  const browser = /Edg\//.test(navigator.userAgent) ? "Edge" : /Firefox\//.test(navigator.userAgent) ? "Firefox" : /Chrome\//.test(navigator.userAgent) ? "Chrome" : "Safari";
  const system = /iPhone/.test(navigator.userAgent) ? "iPhone" : /Android/.test(navigator.userAgent) ? "Android" : /Mac/.test(navigator.userAgent) ? "Mac" : /Windows/.test(navigator.userAgent) ? "Windows" : "Linux";
  return `${browser} on ${system}${web ? " (web app)" : ""}`;
}

// The web app talks only to the server it came from.
const server = () => web ? h("input", { type: "hidden", name: "server", value: location.origin }) : field("Server address", { name: "server", required: true, placeholder: "https://vault.example" });
const device = () => field("Name for this browser", { name: "device", required: true, value: deviceName() });
const remember = () =>
  web && [
    h("label.check", h("input", { type: "checkbox", name: "remember" }), "This is my own computer: keep an encrypted copy here"),
    h("p.quiet.small", "With a copy, you only need your master password next time, and can look things up when the server is off. Without one, nothing is left behind when you close this page."),
  ];

function welcome() {
  show(
    "Set up Obscura",
    null,
    null,
    h("p", "Your passwords are encrypted in this browser before they're sent to your server, which can't read them."),
    web &&
      h("p.quiet", "This page itself comes from the server, so it's only as trustworthy as the server is. The browser extension and phone apps don't have that weakness: use them day to day, and this when you can't."),
    h(
      "div.stack",
      h("button", { type: "button", onclick: create }, h("strong", "I have an invitation"), h("div.quiet", "Make a new account")),
      h("button", { type: "button", onclick: join }, h("strong", "I already use Obscura"), h("div.quiet", web ? "Sign in here, using your emergency kit" : "Add this browser, using your emergency kit")),
    ),
  );
}

function create() {
  show(
    "New account",
    welcome,
    null,
    form(
      [
        server(),
        field("Invitation", { name: "invite", required: true }),
        field("Master password", { type: "password", name: "password", required: true }),
        field("Master password again", { type: "password", name: "again", required: true }),
        h("p.quiet.small", "Four or more random words are strong and easy to type. No one can reset it for you. It's checked against lists of stolen passwords: that sends the first 5 digits of its hash, never the password."),
        device(),
        remember(),
      ],
      "Create account",
      async ({ again, ...values }) => {
        if (values.password !== again) throw new Error("The two passwords are different.");
        kit(await send("create", values), true);
      },
    ),
  );
}

function join() {
  show(
    web ? "Sign in" : "Add this browser",
    welcome,
    null,
    form(
      [
        server(),
        field("Account id", { name: "account", required: true }),
        field("Secret key", { name: "secret", required: true, placeholder: "OB1-…" }),
        password(),
        device(),
        remember(),
      ],
      web ? "Sign in" : "Add this browser",
      async (values) => {
        await send("join", values);
        home();
      },
    ),
  );
}

/// `finish` is for a kit that replaces another, and only counts once it has run.
function kit(details, first, finish) {
  const done = finish ? action("button.main", "Use the new keys", finish) : h("button.main", { type: "button", onclick: home }, "Done");
  done.disabled = first;
  show(
    finish ? "Your new emergency kit" : "Emergency kit",
    first && !finish ? null : settings,
    null,
    finish && h("p", h("strong", "Print this now. "), "Nothing has changed yet: your old kit works until you choose “Use the new keys” below, and never after that."),
    h("p", "You need this and your master password to use Obscura anywhere new. ", h("strong", "Without it, your passwords can't be recovered by anyone.")),
    h(
      "dl",
      [["Server", details.server], ["Account id", details.account], ["Secret key", details.secret_key]].map(([name, value]) => [
        h("dt", name),
        h("dd", h("span.mono", value), h("button.plain.noprint", { type: "button", onclick: () => copy(value, name) }, "Copy")),
      ]),
      h("dt", "Master password"),
      h("dd", "Write it here by hand if you wish: ______________________________"),
    ),
    first &&
      h("label.check", h("input", { type: "checkbox", onchange: (e) => (done.disabled = !e.target.checked) }), "I've printed this or saved it somewhere safe, away from this computer"),
    h("div.buttons", h("button", { type: "button", onclick: () => print() }, "Print"), done),
  );
}

// ---- everyday ----

function unlock() {
  show(
    "Obscura",
    null,
    null,
    form([password()], "Unlock", async (values) => {
      try {
        await send("unlock", values);
      } catch (e) {
        if (e.code === "account_changed") return renew(unlock);
        throw e;
      }
      start();
    }),
  );
}

/// After the keys were changed on another device.
function renew(back) {
  show(
    "Sign in again",
    back,
    null,
    h("p", "Your master password or emergency kit was changed on another device. What you've changed here and not sent is kept."),
    form(
      [password("Master password, as it is now"), field("Secret key, only if there's a new emergency kit", { name: "secret", placeholder: "OB1-…" })],
      "Sign in",
      async (values) => {
        await send("renew", values);
        start();
      },
    ),
  );
}

async function lock() {
  await send("lock");
  unlock();
}

// ---- folders ----

const LOOSE = "No folder";
const opened = new Set([LOOSE]); // while this page is

/// [name, rows] by name, those in no folder last.
function byFolder(rows) {
  const groups = Map.groupBy(rows, (row) => row.folder);
  const names = [...groups.keys()].filter(Boolean).sort((a, b) => a.localeCompare(b));
  return [...names, ...(groups.has("") ? [""] : [])].map((name) => [name || LOOSE, groups.get(name)]);
}

/// Chooses a folder, or names a new one. `value` is what was chosen.
async function folderField(current = "") {
  const names = (await send("folders")).map((f) => f.name);
  const fresh = h("input", { placeholder: "New folder's name", ariaLabel: "New folder's name", autocomplete: "off", hidden: true });
  const pick = h(
    "select",
    { ariaLabel: "Folder" },
    h("option", { value: "none" }, LOOSE),
    names.map((name, i) => h("option", { value: String(i), selected: name === current }, name)),
    h("option", { value: "new" }, "New folder…"),
  );
  pick.onchange = () => {
    fresh.hidden = pick.value !== "new";
    if (!fresh.hidden) fresh.focus();
  };
  return {
    parts: [h("label", "Folder", pick), fresh],
    get value() {
      if (pick.value !== "new") return pick.value === "none" ? "" : names[pick.value];
      if (!fresh.value.trim()) throw new Error("Give the new folder a name.");
      return fresh.value;
    },
  };
}

/// Many at once. `spot` is where the person was before this was drawn again.
async function organise(spot) {
  const { rows } = await send("list", { search: "" });
  const folder = await folderField();
  const groups = byFolder(rows);
  if (groups.at(-1)?.[0] === LOOSE) groups.unshift(groups.pop()); // what's left to do
  const boxes = [];
  const lists = groups.map(([name, inside]) => {
    const mine = inside.map((row) => {
      const box = h("input", { type: "checkbox", value: row.id });
      const text = `${row.title} ${row.username} ${row.folder}`.toLowerCase();
      return { id: row.id, box, text, name: row.title || "Untitled", line: h("label.check", box, h("span", row.title || "Untitled", " ", h("span.quiet.small", row.username))) };
    });
    boxes.push(...mine);
    const all = h("input", { type: "checkbox", ariaLabel: `All in ${name}` });
    // Only those showing, or a search would move what can't be seen.
    all.onchange = () => mine.forEach(({ box, line }) => line.hidden || (box.checked = all.checked));
    return h(
      "div",
      h("div.group", h("label.check", all, h("strong", name)), name !== LOOSE && pencil(`Rename ${name}`, () => {
        const spot = { ...here(), ticked: boxes.filter(({ box }) => box.checked).map(({ id }) => id) };
        renameFolder(name, () => organise(spot));
      })),
      mine.map(({ line }) => line),
    );
  });
  const search = h("input", {
    type: "search",
    placeholder: "Search",
    ariaLabel: "Search",
    oninput: () => {
      const words = search.value.toLowerCase().split(/\s+/);
      for (const { box, text, line } of boxes) {
        line.hidden = !words.every((word) => text.includes(word));
        if (line.hidden) box.checked = false;
      }
    },
  });
  // What to hold still: the first row in view that isn't about to go. The next
  // one down takes the place of the one that went.
  const here = () => {
    const top = Math.max(0, main.querySelector("section").getBoundingClientRect().top);
    const showing = boxes.filter(({ line }) => !line.hidden);
    const staying = showing.filter(({ box }) => !box.checked);
    const still = staying.find(({ line }) => line.getBoundingClientRect().top >= top) ?? staying.at(-1);
    const next = showing.slice(showing.findLastIndex(({ box }) => box.checked) + 1)[0];
    return { search: search.value, still: still?.id, top: still?.line.getBoundingClientRect().top, next: next?.id };
  };
  const ticked = () => {
    const ids = boxes.filter(({ box }) => box.checked).map(({ box }) => box.value);
    if (!ids.length) throw new Error("Tick at least one.");
    return ids;
  };
  await show(
    "Organise",
    home,
    null,
    h("p", "Tick items to move them to a folder, or delete them."),
    search,
    lists,
    h(
      "div.move",
      folder.parts,
      action("button.main", "Move", async () => {
        const ids = ticked();
        const spot = here();
        await send("file", { ids, folder: folder.value });
        await organise(spot);
        toast(`Moved ${ids.length}`);
      }),
      " ",
      action("button.danger", "Delete", () => {
        const ids = ticked();
        const spot = here();
        const names = boxes.filter(({ box }) => box.checked).map(({ name }) => name).join(", ");
        remove(ids, ids.length > 1 ? `these ${ids.length}: ${names}` : names, () => organise({ ...spot, ticked: ids }), () => organise(spot));
      }),
    ),
  );
  if (!spot) return;
  search.value = spot.search;
  search.oninput();
  for (const { id, box } of boxes) box.checked = Boolean(spot.ticked?.includes(id));
  const row = (id) => boxes.find((b) => b.id === id);
  row(spot.next)?.box.focus({ preventScroll: true });
  const moved = (row(spot.still)?.line.getBoundingClientRect().top ?? 0) - (spot.top ?? 0);
  if (row(spot.still)) scroller().scrollTop += moved;
}

// The popup scrolls inside itself, a tab as a whole.
const scroller = () => (inTab ? document.scrollingElement : main.querySelector("section"));

/// `back` is given the new name, if there is one.
function renameFolder(name, back) {
  const rename = async (to) => {
    await send("renameFolder", { from: name, to });
    await back(to);
  };
  show(
    "Rename folder",
    () => back(),
    null,
    form([field("Name", { name: "to", value: name, required: true, autofocus: true })], "Rename", ({ to }) => rename(to)),
    h("p.quiet", "If there's a folder with that name already, the two become one."),
    action("button.danger", "Remove this folder, but keep what's in it", () => rename("")),
  );
}

async function home() {
  const results = h("div");
  const search = h("input", {
    type: "search",
    placeholder: "Search",
    ariaLabel: "Search",
    autofocus: true,
    oninput: () => draw(),
  });
  let latest = 0;
  async function draw() {
    const mine = ++latest;
    const { rows, host } = await send("list", { tab: page, search: search.value });
    if (mine !== latest) return;
    const here = rows.filter((row) => row.matches === 2);
    const rest = rows.filter((row) => row.matches !== 2);
    const line = (row) =>
      h(
        "li",
        h("button.open", { type: "button", onclick: () => item(row.id) }, h("strong", row.title || "Untitled"), h("span", row.username || (row.passkey ? "Passkey" : row.totp ? "One-time code" : "No username"))),
        host && (row.password || row.totp || row.username) && action("button.fill", "Fill", () => fill(row.id)),
      );
    const folders = (rows) => {
      const groups = byFolder(rows);
      // A search shows what it found, wherever it is.
      if (search.value || (groups.length === 1 && groups[0][0] === LOOSE)) return h("ul.list", rows.map(line));
      return h("div", groups.map(([name, inside]) => {
        const rename = () => {
          const at = scroller().scrollTop;
          renameFolder(name, async (to) => {
            if (to && opened.delete(name)) opened.add(to.trim().replace(/\s+/g, " "));
            await home();
            scroller().scrollTop = at;
          });
        };
        const title = h("summary", h("strong", name), h("span.quiet", ` ${inside.length}`), name !== LOOSE && pencil(`Rename ${name}`, rename));
        const box = h("details", title, h("ul.list", inside.map(line)));
        box.open = opened.has(name);
        box.ontoggle = () => (box.open ? opened.add(name) : opened.delete(name));
        return box;
      }));
    };
    results.replaceChildren(
      ...(host ? [h("h2", `For ${host}`), here.length ? h("ul.list", here.map(line)) : h("p.quiet", "Nothing saved for this site yet.")] : []),
      ...(rest.length ? [h("div.group", h("h2", host ? "Everything else" : "All items"), action("button.plain", "Organise", organise)), folders(rest)] : []),
      ...(rows.length || search.value ? [] : [h("p.quiet", "Your vault is empty. Add an item, or import from Bitwarden or 2FAS in Settings.")]),
      ...(!rows.length && search.value ? [h("p.quiet", "Nothing matches.")] : []),
    );
  }
  await show(
    "Obscura",
    null,
    [
      action("button.plain", "Add", add),
      h("button.plain", { type: "button", onclick: settings }, "Settings"),
      action("button.plain", "Lock", lock),
    ],
    search,
    results,
  );
  search.style.marginBottom = "14px";
  await draw();
  refresh = async () => {
    state = await send("state");
    main.querySelector(".status").replaceChildren(...banner());
    await draw();
  };
}

async function fill(id, options = {}) {
  const { proposal, filled, wanted } = await send("fill", { tab: page, id, ...options });
  if (proposal) return offer(id, proposal);
  if (!filled && wanted) throw new Error("This page wants a one-time code, and this login has none. Edit it to add one.");
  if (!filled) throw new Error("There's nothing to fill on this page.");
  if (!inTab) window.close();
  else toast("Filled");
}

const WARNINGS = {
  looks_like: (site) => `This is not ${site}, which this login is for, but its name is similar. Sites that steal passwords do this.`,
  insecure: () => "This page isn't secure: others on the network can read what you type into it.",
  internationalised: () => "This name uses letters that can pass for others. It's shown in its plain form.",
};

async function offer(id, { display, warnings, origin }) {
  const { title } = await send("get", { id });
  const risky = warnings.length > 0;
  show(
    "Different site",
    home,
    null,
    h("p", h("strong", title), " isn't saved for the site you're on:"),
    h("div.site", display),
    warnings.map(({ kind, site }) => h("p.error", WARNINGS[kind]?.(site) ?? "Check this carefully.")),
    h("p", "Add it only if you know this site uses the same login."),
    h(
      "div.stack",
      action(risky ? "button" : "button.main", "Add this site and fill", () => fill(id, { add: true, shown: origin })),
      action("button", "Fill just this once", () => fill(id, { shown: origin })),
      h("button", { type: "button", onclick: home }, "Don't fill"),
    ),
  );
}

const where = (a) => a.host ? `${a.host}${a.port ? `:${a.port}` : ""}` : (a.bundle_id ?? a.package);
const kindOf = (a) => ({ website: a.scope === "host" ? "this address only" : "and the rest of its site", ios_app: "iPhone app", android_app: "Android app" })[a.type];

async function item(id) {
  const it = await send("get", { id });
  const secret = (label, value) => {
    const text = h("span.mono", "••••••••••");
    const reveal = h("button.plain", { type: "button" }, "Show");
    reveal.onclick = () => {
      const hidden = reveal.textContent === "Show";
      text.textContent = hidden ? value : "••••••••••";
      reveal.textContent = hidden ? "Hide" : "Show";
    };
    return [h("dt", label), h("dd", text, reveal, action("button.plain", "Copy", () => copy(value, label)))];
  };
  const codes = h("div");
  await show(
    it.title || "Untitled",
    home,
    [
      action("button.plain", "Edit", () => edit(id, it)),
      h("button.plain.danger", { type: "button", onclick: () => remove([id], it.title, () => item(id)) }, "Delete"),
    ],
    h(
      "dl",
      it.username && [h("dt", "Username"), h("dd", h("span", it.username), action("button.plain", "Copy", () => copy(it.username, "Username")))],
      it.password && secret("Password", it.password),
      codes,
      it.folder && [h("dt", "Folder"), h("dd", h("span", it.folder))],
      it.associations?.length && [h("dt", "Used for"), it.associations.map((a) => h("dd", h("span", where(a), " ", h("span.quiet.small", `(${kindOf(a)})`))))],
      it.passkeys?.length && [h("dt", "Passkeys"), it.passkeys.map((p) => h("dd", h("span", p.rp_id, p.user_name && h("span.quiet", ` ${p.user_name}`), p.replaced && h("span.quiet.small", " (older, in case the site never saved the newer one)"))))],
      it.fields?.map((f) => (f.hidden ? secret(f.name || "Field", f.value) : [h("dt", f.name || "Field"), h("dd", h("span", f.value))])),
      it.notes && [h("dt", "Notes"), h("dd", h("span.notes", it.notes))],
      it.password_history?.map((old) => secret(`Password until ${new Date(old.replaced * 1000).toLocaleDateString()}`, old.password)),
    ),
  );
  if (!it.totp?.length) return;
  const tick = async () => {
    const list = await send("codes", { id });
    codes.replaceChildren(
      ...list.flatMap(({ code, left, period }) => [
        h("dt", `One-time code, changes in ${left} s`),
        timeLeft(h("dd", h("span.code", code), action("button.plain", "Copy", () => copy(code, "Code"))), left, period),
      ]),
    );
  };
  await tick();
  timer = setInterval(() => tick().catch(unlock), 1000);
}

/// Behind a code: full when it's new, its left edge moving right each second
/// until it's gone. Green for the first half, amber until the last sixth
/// (15 and 25 seconds of 30), then red.
function timeLeft(el, left, period) {
  period = Math.max(period || 30, 1);
  const used = (period - left) / period;
  el.classList.add("time-left", used < 0.5 ? "fresh" : used < 5 / 6 ? "aging" : "ending");
  // Through the CSSOM: the pages' policy refuses style attributes.
  el.style.setProperty("--left", String(left / period));
  return el;
}

async function add() {
  const seen = page === undefined ? {} : await send("capture", { tab: page }).catch(() => ({}));
  const associations = seen.website ? [await send("website", { address: new URL(seen.website).origin, exact: false })] : [];
  await edit(null, { title: seen.title ?? "", username: seen.username ?? "", password: seen.password ?? "", associations });
}

async function edit(id, it) {
  const folder = await folderField(it.folder);
  const secret = h("input", { name: "password", type: "text", value: it.password ?? "", className: "mono", autocomplete: "off", spellcheck: false });
  const sites = h("div");
  const site = (a) => {
    const row = h("div.row");
    if (a && a.type !== "website") {
      row.kept = a;
      row.append(h("span", where(a), " ", h("span.quiet.small", `(${kindOf(a)})`)));
    } else {
      row.append(
        h("input", { value: a ? (a.insecure ? "http://" : "") + where(a) : "", placeholder: "example.com", ariaLabel: "Website", spellcheck: false }),
        h("select", { ariaLabel: "How it matches" }, h("option", { value: "site" }, "and the rest of its site"), h("option", { value: "host", selected: a?.scope === "host" }, "only this")),
      );
    }
    row.append(h("button.plain.danger", { type: "button", ariaLabel: "Remove", onclick: () => row.remove() }, "✕"));
    sites.append(row);
    return row;
  };
  (it.associations ?? []).forEach(site);
  if (!it.associations?.length) site(null);

  const kept = (list, name) => (list ?? []).map((entry) => ({ entry, box: h("input", { type: "checkbox", checked: true }), name: name(entry) }));
  const codes = kept(it.totp, (t) => `One-time code${t.issuer ? ` for ${t.issuer}` : ""}`);
  const passkeys = kept(it.passkeys, (p) => `${p.replaced ? "Older passkey" : "Passkey"} for ${p.rp_id}${p.user_name ? ` (${p.user_name})` : ""}`);

  show(
    id ? "Edit" : "New item",
    () => (id ? item(id) : home()),
    null,
    form(
      [
        field("Name", { name: "title", value: it.title ?? "", required: true, autofocus: !it.title }),
        field("Username", { name: "username", value: it.username ?? "" }),
        h("label", "Password", secret),
        h(
          "div.pair",
          action("button.plain", "Generate a password", async () => (secret.value = await send("generate", { phrase: false }))),
          action("button.plain", "Generate a pass phrase", async () => (secret.value = await send("generate", { phrase: true }))),
        ),
        folder.parts,
        h("h2", "Websites and apps"),
        sites,
        h("button.plain", { type: "button", onclick: () => site(null).querySelector("input").focus() }, "Add a website"),
        h("h2", "One-time codes and passkeys"),
        [...codes, ...passkeys].map(({ box, name }) => h("label.check", box, name)),
        field("Add a one-time code: its secret or otpauth:// address", { name: "totp" }),
        h("label", "Notes", h("textarea", { name: "notes", rows: 3, value: it.notes ?? "" })),
      ],
      "Save",
      async (values) => {
        const associations = [];
        for (const row of sites.children) {
          if (row.kept) associations.push(row.kept);
          else if (row.querySelector("input").value.trim()) {
            associations.push(await send("website", { address: row.querySelector("input").value, exact: row.querySelector("select").value === "host" }));
          }
        }
        const left = (list) => list.filter(({ box }) => box.checked).map(({ entry }) => entry);
        const totp = left(codes);
        if (values.totp.trim()) totp.push(await send("totp", { text: values.totp }));
        const { title, username, password, notes } = values;
        const saved = await send("save", { id: id ?? undefined, item: { ...it, title, folder: folder.value, username, password, notes, associations, totp, passkeys: left(passkeys) } });
        item(saved);
      },
      id && h("button.danger", { type: "button", onclick: () => remove([id], it.title, () => item(id)) }, "Delete"),
    ),
  );
}

function remove(ids, title, back, done = home) {
  const many = ids.length > 1;
  show(
    many ? "Delete items" : "Delete item",
    back,
    null,
    h("p", "Delete ", h("strong", title || "Untitled"), ` and any passkeys in ${many ? "them" : "it"}, on all your devices? This can't be undone.`),
    h("div.buttons", action("button.danger", "Delete", async () => (await send("delete", { ids }), done())), h("button", { type: "button", onclick: back }, many ? "Keep them" : "Keep it")),
  );
}

// ---- settings ----

const LOCKS = [[1, "1 minute"], [5, "5 minutes"], [15, "15 minutes"], [60, "1 hour"], [240, "4 hours"], [0, web ? "When this page closes" : "When the browser closes"]];

const SEPARATORS = { "-": "Hyphen  -", " ": "Space", ".": "Full stop  .", ",": "Comma  ,", _: "Underscore  _", "+": "Plus  +", "=": "Equals  =", "/": "Slash  /", ":": "Colon  :" };

/// How new passwords and pass phrases are made, with one of each to look at.
function recipeFields() {
  const number = (least, most) => h("input", { type: "number", min: least, max: most });
  const length = number(8, 128);
  const symbols = h("input", { className: "mono", autocomplete: "off", spellcheck: false });
  const words = number(4, 12);
  const separator = h("select", Object.entries(SEPARATORS).map(([value, name]) => h("option", { value }, name)));
  const examples = [h("p.mono.example"), h("p.mono.example")];
  const draw = async (recipe) => {
    length.value = recipe.length;
    symbols.value = recipe.symbols;
    words.value = recipe.words;
    separator.value = recipe.separator;
    for (const [i, el] of examples.entries()) el.textContent = await send("generate", { phrase: i === 1 });
  };
  const box = h(
    "div",
    h("h2", "New passwords, on all your devices"),
    h("div.pair", h("label", "Characters", length), h("label", "Special characters to use", symbols)),
    h("p.quiet.small", "Take out any that a site refuses, or all of them for letters and digits only."),
    examples[0],
    h("h2", "New pass phrases"),
    h("div.pair", h("label", "Words", words), h("label", "Between them", separator)),
    examples[1],
  );
  box.onchange = async () => {
    const recipe = { length: Math.max(0, Math.round(Number(length.value))), symbols: symbols.value, words: Math.max(0, Math.round(Number(words.value))), separator: separator.value };
    // What it says is used: out of range becomes the nearest that isn't.
    await draw(await send("recipe", { recipe }));
    toast("Saved");
  };
  draw(state.settings.recipe);
  return box;
}

async function settings() {
  await show(
    "Settings",
    home,
    null,
    h(
      "label",
      "Lock when not used for",
      h(
        "select",
        { onchange: (e) => send("settings", { lockAfter: e.target.value }).then(() => toast("Saved")) },
        LOCKS.map(([value, name]) => h("option", { value, selected: value === state.settings.lockAfter }, name)),
      ),
    ),
    h("p.quiet.small", web ? "It also locks when you close or reload this page." : "It also locks when your screen does, and asks for your password at least every 14 days."),
    recipeFields(),
    h("h2", "Your account"),
    h(
      "div.stack",
      h("button", { type: "button", onclick: () => (web ? importer() : open("import")) }, "Import from Bitwarden or 2FAS"),
      h("button", { type: "button", onclick: () => (web ? newPassword() : open("password")) }, "Change the master password"),
      h("button", { type: "button", onclick: devices }, "Devices signed in"),
      h("button", { type: "button", onclick: () => confirm("Emergency kit", "Show it", "kit", kit) }, "Show the emergency kit"),
      h("button.danger", { type: "button", onclick: () => confirm("Remove from this browser", "Remove", "forget", () => location.reload(), "Your account and other devices aren't affected. You'll need your emergency kit to add this browser again. Changes that haven't been sent will be lost.") }, "Remove from this browser"),
    ),
  );
}

function confirm(title, button, command, then, text) {
  show(
    title,
    settings,
    null,
    text && h("p", text),
    form([password()], button, async (values) => then(await send(command, values))),
  );
}

async function devices() {
  await show("Devices signed in", settings, null, h("p.quiet", "Loading…"));
  const section = main.querySelector("section");
  try {
    const list = await send("devices");
    section.replaceChildren(
      h(
        "ul.list",
        list.map((d) =>
          h(
            "li",
            h("div.open", h("strong", d.name, d.current ? " (this one)" : ""), h("span", `Last seen ${new Date(d.last_seen * 1000).toLocaleString()}`)),
            !d.current && h("button.fill", { type: "button", onclick: () => shutOut(d) }, "Shut out"),
          ),
        ),
      ),
    );
  } catch (e) {
    section.replaceChildren(h("p.error", e.message));
  }
}

const REPLACE = "Also make a new secret key: choose this if a device or an emergency kit was lost or stolen";

function newPassword() {
  show(
    "Change the master password",
    settings,
    null,
    h("p", "Everything is encrypted again with new keys. Your other devices stop syncing until you type the new password on them."),
    form(
      [
        password("Master password now"),
        field("New master password", { type: "password", name: "next", required: true }),
        field("New master password again", { type: "password", name: "again", required: true }),
        h("p.quiet.small", "Four or more random words are strong and easy to type. No one can reset it for you. It's checked against lists of stolen passwords: that sends the first 5 digits of its hash, never the password."),
        h("label.check", h("input", { type: "checkbox", name: "replace" }), REPLACE),
      ],
      "Change it",
      async ({ again, ...values }) => {
        if (values.next !== again) throw new Error("The two new passwords are different.");
        await changeKeys(values);
      },
    ),
  );
}

/// Only new keys do that: a device that has the old ones can always sign in.
function shutOut(d) {
  if (!inTab) return open("devices"); // there may be a kit to print
  show(
    "Shut out a device",
    devices,
    null,
    h("p", h("strong", d.name), " and your other devices will stop syncing. Each needs your master password before it can start again."),
    h("p", "It keeps the copy it already has. If someone else has it, also change the passwords that matter most, on the sites themselves."),
    form(
      [password(), h("label.check", h("input", { type: "checkbox", name: "replace", checked: true }), REPLACE)],
      "Shut it out",
      changeKeys,
    ),
  );
}

async function changeKeys(values) {
  const next = await send("changeKeys", values);
  const done = async () => {
    await show("Done", null, null, h("p", "Everything has new keys. On your other devices, Obscura will ask for your master password", next ? " and the new secret key." : "."), h("div.buttons", h("button.main", { type: "button", onclick: home }, "Done")));
  };
  if (!next) return done();
  kit(next, true, async () => {
    await send("finishKeys");
    await done();
  });
}

function importer() {
  show(
    "Import",
    home,
    null,
    h("p", "Import Bitwarden first, then 2FAS, so its codes can be matched to your logins."),
    h(
      "ul.quiet",
      h("li", "Bitwarden: Tools, Export vault, format “.json (Encrypted)”, type “Password protected”."),
      h("li", "2FAS: Settings, 2FAS Backup, Export to file, with a password."),
    ),
    form(
      [
        h("label", "Export file", h("input", { type: "file", name: "file", required: true, accept: ".json,.2fas" })),
        field("The export's password", { type: "password", name: "password" }),
      ],
      "Read the file",
      async (values) => {
        const bytes = new Uint8Array(await values.file.arrayBuffer());
        let text = "";
        for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode(...bytes.subarray(i, i + 32768));
        review(await send("preview", { file: btoa(text), password: values.password }));
      },
    ),
  );
}

// `homes`: for a code's place in `found.codes`, the login it goes in, as
// { id, name }. Starts as what the core suggested; the person can change any.
function review(found, homes = suggested(found.codes)) {
  const { items, passkeys, codes, notices } = found;
  const matched = Object.keys(homes).length;
  const line = (c, i) =>
    h(
      "li",
      h(
        "button.open",
        { type: "button", onclick: () => pickHome(found, homes, i) },
        h("strong", `${c.issuer} ${c.account}`.trim() || "Untitled"),
        h("span", homes[i] ? `Put in ${homes[i].name}` : "Becomes an item of its own"),
      ),
    );
  show(
    "Import",
    importer,
    null,
    items > 0 && h("p", h("strong", `${items} items`), passkeys ? `, with ${passkeys} passkeys.` : "."),
    codes.length > 0 && [
      h("p", h("strong", `${codes.length} one-time codes`), `, ${matched} matched to logins. Choose one to change where it goes.`),
      h("ul.list", codes.map(line)),
    ],
    notices.length > 0 && [h("h2", "Worth a look"), h("ul.scroll", notices.map((n) => h("li", `${n.entry || "Untitled"}: ${n.message}`)))],
    h(
      "div.buttons",
      action("button.main", "Import", async () => {
        const chosen = Object.fromEntries(Object.entries(homes).map(([i, home]) => [i, home.id]));
        const count = await send("import", { homes: chosen });
        show("Import", home, null, h("p", `Imported ${count}. `, h("strong", "Now delete the export file"), ", and empty the bin."), h("div.buttons", h("button", { type: "button", onclick: importer }, "Import another"), h("button.main", { type: "button", onclick: home }, "Done")));
      }),
      h("button", { type: "button", onclick: importer }, "Cancel"),
    ),
  );
}

const suggested = (codes) =>
  Object.fromEntries(codes.flatMap((c, i) => (c.home_id ? [[i, { id: c.home_id, name: c.home }]] : [])));

// Chooses the login code `i` goes in, or none.
async function pickHome(found, homes, i) {
  const code = found.codes[i];
  const choose = (home) => {
    const next = { ...homes };
    if (home) next[i] = home;
    else delete next[i];
    review(found, next);
  };
  const results = h("div");
  const search = h("input", { type: "search", placeholder: "Search logins", ariaLabel: "Search logins", autofocus: true, oninput: () => draw() });
  let latest = 0;
  async function draw() {
    const mine = ++latest;
    const { rows } = await send("list", { search: search.value });
    if (mine !== latest) return;
    const option = (text, detail, home) =>
      h(
        "li",
        h(
          "button.open",
          { type: "button", onclick: () => choose(home), ariaCurrent: homes[i]?.id === home?.id ? "true" : null },
          h("strong", (homes[i]?.id === home?.id ? "✓ " : "") + text),
          h("span", detail),
        ),
      );
    results.replaceChildren(
      h("ul.list", option("None", "Make it an item of its own", null)),
      h("h2", "Logins"),
      rows.length
        ? h("ul.list", rows.map((r) => option(r.title || "Untitled", r.username || "No username", { id: r.id, name: `${r.title} (${r.username})` })))
        : h("p.quiet", "Nothing matches."),
    );
  }
  await show(`Where ${`${code.issuer} ${code.account}`.trim() || "this code"} goes`, () => review(found, homes), null, search, results);
  search.style.marginBottom = "14px";
  await draw();
}

onChange((locked, over) => {
  if (over) {
    clearInterval(timer);
    main.replaceChildren(h("section", h("p", over)));
  } else if (locked) unlock();
  else refresh?.();
});

// Whatever nothing else dealt with. Locked while open is the usual one.
addEventListener("unhandledrejection", ({ reason }) => {
  if (reason?.code === "locked") return unlock();
  main.querySelector("section")?.prepend(h("p.error", { role: "alert" }, reason?.message ?? String(reason)));
});

start();
