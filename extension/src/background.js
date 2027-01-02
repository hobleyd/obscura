// The only part that holds the unlocked vault (in core.js), talks to the server
// or answers passkey requests. Pages and content scripts are not trusted with
// anything they don't need; popup.js and prompt.js only draw what this says.

import { commands, keep, lock, need, now, onVault, ready, run, started, sync, tick, touch, troubled, vault } from "./core.js";
import { generate, may_use, website } from "./wasm/obscura.js";
import { fillCode, fillLogin, survey } from "./fill.js";
import { asking, typedName } from "./sender.js";

const ext = globalThis.browser ?? globalThis.chrome;

const VERIFIED = 5 * 60; // how long typing the password counts as proving who you are

// ---- filling ----

/// Empty for a tab that has closed, or that we may not see.
async function tabUrl(tabId) {
  const tab = await ext.tabs.get(tabId).catch(() => null);
  return tab?.url ?? "";
}

async function inPage(tabId, func, args = [], frameIds) {
  const target = { tabId, ...(frameIds ? { frameIds } : { allFrames: true }) };
  try {
    return await ext.scripting.executeScript({ target, func, args });
  } catch (e) {
    if (frameIds) throw e;
    return inPage(tabId, func, args, [0]); // some frame is off limits
  }
}

/// Fills an item's login and its code, whichever of them is asked for. Only
/// frames the item belongs to are given anything; `shown` allows one other
/// site: the one the person was shown and agreed to.
async function fill(tabId, id, shown) {
  const mine = need();
  const url = await tabUrl(tabId);
  if (!/^https?:/.test(url)) throw new Error("this page can't be filled");
  const top = new URL(url).origin;
  if (shown && shown !== top) throw new Error("the page has moved to another site, so nothing was filled");
  if (!mine.is_for(id, url) && !shown) return { proposal: { ...JSON.parse(mine.propose(id, url)), origin: top } };
  const item = JSON.parse(mine.get(id));
  let filled = 0;
  let wanted = false; // a code that the item hasn't got
  for (const { frameId, result } of await inPage(tabId, survey)) {
    if (!result || !(mine.is_for(id, result.origin) || result.origin === shown)) continue;
    // Each checks its origin again: the frame may have moved on since.
    let done = false;
    if (result.login) {
      const args = [result.origin, item.username ?? "", item.password ?? ""];
      done = (await inPage(tabId, fillLogin, args, [frameId]))[0]?.result;
    }
    wanted ||= result.code && !item.totp?.length;
    if (result.code && item.totp?.length) {
      const [{ code }] = JSON.parse(mine.codes(id, now()));
      done = (await inPage(tabId, fillCode, [result.origin, code], [frameId]))[0]?.result || done;
    }
    if (done) filled++;
  }
  return { filled, wanted };
}

async function shortcut(tab) {
  await ready();
  if (vault && tab?.id !== undefined) {
    await touch();
    const here = JSON.parse(vault.list(tab.url ?? "", "")).filter((row) => row.matches === 2);
    if (here.length === 1 && (await fill(tab.id, here[0].id)).filled) return;
  }
  await ext.action.openPopup?.();
}

// ---- the toolbar icon ----

// On a tab whose site has logins, how many, while unlocked. A sync problem's
// "!" (set for every tab, in platform.js) wins: a tab's own text would hide it.
async function badge(tab) {
  if (tab?.id === undefined) return;
  await ready();
  const url = tab.url ?? "";
  const count = vault && !troubled && /^https?:/.test(url) ? JSON.parse(vault.list(url, "")).filter((row) => row.matches === 2).length : 0;
  const tabId = tab.id;
  try {
    // Back to the "!"'s colour without a count: not every browser can clear it.
    await ext.action.setBadgeBackgroundColor({ tabId, color: count ? "#1f5c52" : "#b45309" });
    await ext.action.setBadgeTextColor?.({ tabId, color: "#ffffff" });
    await ext.action.setBadgeText({ tabId, text: count ? String(Math.min(count, 99)) : null });
  } catch {} // the tab has closed
}

const badgeShown = async () => {
  for (const tab of await ext.tabs.query({ active: true })) await badge(tab);
};

ext.tabs.onActivated.addListener(({ tabId }) => ext.tabs.get(tabId).then(badge, () => {}));
ext.tabs.onUpdated.addListener((_, change, tab) => {
  if (change.url || change.status === "complete") badge(tab);
});
onVault(badgeShown);
started.then(badgeShown);

// A padlock while locked. The manifest starts with it, since a browser can open
// without running this.
async function padlock() {
  const { profile } = await ext.storage.local.get("profile");
  const locked = Boolean(profile && !vault);
  const name = locked ? "locked-" : "";
  await ext.action.setIcon({ path: { 16: `/icons/${name}16.png`, 32: `/icons/${name}32.png` } });
  if (locked) await ext.action.setBadgeText({ text: "" }); // a sync's "!" would cover it
  if (locked || !troubled) await ext.action.setTitle({ title: locked ? "Obscura: locked" : "Obscura" });
}
onVault(padlock);

// ---- passkeys ----

// A page asked navigator.credentials for something (page.js, through relay.js).
// `sender` is the browser's word for who is asking; the page's is never used.
const asks = new Map();

ext.runtime.onConnect.addListener((port) => {
  if (port.name !== "passkey" || port.sender?.id !== ext.runtime.id || !port.sender.tab) return port.disconnect();
  port.onMessage.addListener(async (message) => {
    if (message.ping) return; // keeps this page loaded while someone decides
    let answer = { browser: true };
    try {
      answer = await passkey(port, message);
    } catch (e) {
      console.warn("passkey:", e.message);
    }
    try {
      port.postMessage({ id: message.id, ...answer });
    } catch {} // the page has gone
  });
  port.onDisconnect.addListener(() => {
    for (const [id, ask] of asks) if (ask.port === port) finish(id, { browser: true });
  });
});

async function passkey(port, { kind, options }) {
  await ready();
  const { profile } = await ext.storage.local.get("profile");
  if (kind === "available") return { available: Boolean(profile) };
  const { sender } = port;
  const site = new URL(sender.url).origin;
  // Someone else's page inside this one: leave it to the browser's rules.
  if (!profile || (sender.frameId !== 0 && new URL(sender.tab.url).origin !== site)) return { browser: true };
  if (!["create", "get"].includes(kind) || !may_use(site, options.rpId)) return { browser: true };
  if ([...asks.values()].some((ask) => ask.tab === sender.tab.id)) return { browser: true };
  if (vault && kind === "get" && !choices(site, options).length) return { browser: true };

  return prompted({ port, kind, options, site, tab: sender.tab.id });
}

/// Shows prompt.html, and waits for what's chosen there.
async function prompted(ask) {
  const id = crypto.randomUUID();
  const done = new Promise((resolve) => asks.set(id, { ...ask, resolve, window: null }));
  try {
    const window = await ext.windows.create({
      url: ext.runtime.getURL(`prompt.html?id=${id}`),
      type: "popup",
      width: 420,
      height: 560,
    });
    if (asks.has(id)) asks.get(id).window = window.id;
    else ext.windows.remove(window.id).catch(() => {}); // given up on already
  } catch {
    finish(id, { browser: true });
  }
  return done;
}

const choices = (site, options) => JSON.parse(vault.passkeys(site, options.rpId, JSON.stringify(options.allowed)));

function finish(id, answer) {
  const ask = asks.get(id);
  if (!ask) return;
  asks.delete(id);
  ask.resolve(answer);
  if (ask.window !== null) ext.windows.remove(ask.window).catch(() => {});
}

ext.windows.onRemoved.addListener((window) => {
  for (const [id, ask] of asks) if (ask.window === window) finish(id, { cancelled: true });
});

ext.tabs.onRemoved.addListener((tab) => {
  for (const [id, ask] of asks) if (ask.tab === tab) finish(id, { cancelled: true });
});

// ---- the browser's own sign-in box ----

// A server can ask for a login itself (HTTP authentication), and the browser
// then shows a box that no extension can fill. This offers a login first, in
// our window, and leaves the rest to the browser. Nothing goes without being
// chosen: any page of a site can ask, even one its owner didn't write.
const signIns = new Map(); // what's being asked now: a page can need it for several things at once
const tried = new Set(); // the requests answered already, so refused if they ask again

const logins = (site) => JSON.parse(vault.list(site, "")).filter((row) => row.matches === 2 && row.password);

async function signIn({ url, tabId, type, isProxy, realm, requestId }) {
  await ready();
  const { profile } = await ext.storage.local.get("profile");
  const site = new URL(url).origin;
  if (!profile || isProxy || tabId < 0) return {};
  // Only for the site the person is at or going to, not for what another puts in its pages.
  if (type !== "main_frame" && new URL((await tabUrl(tabId)) || "about:blank").origin !== site) return {};
  if (vault && !logins(site).length) return {};
  const key = JSON.stringify([tabId, site, realm]);
  const refused = tried.has(requestId);
  if (!signIns.has(key)) {
    const answer = prompted({ port: null, kind: "login", site, tab: tabId, realm, refused }).finally(() => signIns.delete(key));
    signIns.set(key, answer);
  }
  const { login, cancelled } = await signIns.get(key);
  if (login) tried.add(requestId);
  return login ? { authCredentials: login } : { cancel: Boolean(cancelled) };
}

const everywhere = { urls: ["https://*/*", "http://*/*"] };
ext.webRequest.onAuthRequired.addListener(
  (details, answer) => {
    signIn(details).then(answer, () => answer({}));
  },
  everywhere,
  ["asyncBlocking"],
);
for (const over of [ext.webRequest.onCompleted, ext.webRequest.onErrorOccurred]) over.addListener(({ requestId }) => tried.delete(requestId), everywhere);

async function verifiedRecently() {
  const { times } = await ext.storage.session.get("times");
  return Boolean(vault && times && now() - times.verified < VERIFIED);
}

const prompt = {
  async about({ id }) {
    const ask = asks.get(id);
    if (!ask) throw new Error("this request is over");
    const { kind, options, site } = ask;
    const about = { kind, site, user: options?.userName, locked: !vault };
    if (kind === "login") {
      const { realm, refused } = ask;
      return { ...about, realm: realm?.slice(0, 200), refused, choices: vault ? logins(site) : [] };
    }
    if (!vault) return about;
    about.password = options.verification === "required" && !(await verifiedRecently());
    if (kind === "get") about.choices = choices(site, options);
    else {
      about.homes = JSON.parse(vault.passkey_homes(site));
      about.exists = options.excluded.length > 0 && JSON.parse(vault.passkeys(site, options.rpId, JSON.stringify(options.excluded))).length > 0;
    }
    return about;
  },

  async answer({ id, action, item, credential, password }) {
    const ask = asks.get(id);
    if (!ask) throw new Error("this request is over");
    if (action === "cancel") return finish(id, { cancelled: true });
    if (action === "browser") return finish(id, { browser: true });
    if (action === "exists") return finish(id, { exists: true });
    const mine = need();
    if (ask.kind === "login") {
      // Checked again: only a login that belongs here, whatever the window says.
      if (!logins(ask.site).some((row) => row.id === item)) throw new Error("that login isn't for this site");
      const { username, password } = JSON.parse(mine.get(item));
      await touch();
      return finish(id, { login: { username: username ?? "", password } });
    }
    if (password) {
      if (!mine.check_password(password)) throw new Error("wrong password");
      await touch({ verified: now() });
    }
    const verified = await verifiedRecently();
    const { kind, options, site } = ask;
    if (options.verification === "required" && !verified) throw new Error("enter your master password");
    if (kind === "get") {
      const used = mine.use_passkey(site, options.rpId, options.challenge, item, credential, verified);
      return finish(id, { credential: JSON.parse(used) });
    }
    const request = {
      rp_id: options.rpId,
      rp_name: options.rpName,
      user_id: options.userId,
      user_name: options.userName,
      display_name: options.displayName,
      challenge: options.challenge,
    };
    const made = mine.create_passkey(site, JSON.stringify(request), item ?? undefined, verified, now());
    // On disk before the site hears of it: it may never offer to make another.
    await keep();
    finish(id, { credential: JSON.parse(made) });
    sync();
  },
};

// ---- new passwords, offered in pages ----

// offer.js asks, from inside a page, so a page that took over its process could
// ask the same. It learns whether there's a login for its own site, and can add
// one there if there isn't. Nothing here gives it anything from the vault.

const saved = (site) => JSON.parse(vault.list(site, "")).some((row) => row.matches === 2 && row.password);

/// The logins made this way since the browser started, and for which site: the
/// only ones a page can change.
const made = async () => (await ext.storage.session.get("made")).made ?? {};

const offers = {
  async ask(site, { id }) {
    return { offer: Boolean(vault) && (!saved(site) || (await made())[id] === site) };
  },

  /// `most` is the longest the page takes.
  async make(_, { most }) {
    const wanted = JSON.parse(need().recipe());
    if (Number.isInteger(most)) wanted.length = Math.min(wanted.length, Math.max(most, 0));
    const text = JSON.stringify(wanted);
    const phrase = generate(text, true);
    return { password: generate(text, false), phrase: phrase.length > most ? null : phrase };
  },

  async use(site, { id, password }, sender) {
    if (typeof password !== "string" || password.length < 8 || password.length > 200) throw new Error("unexpected data");
    const username = await typedName(sender, site);
    const known = await made();
    const mine = need();
    const again = known[id] === site;
    if (!again && saved(site)) throw new Error("there's a login for this site already");
    const item = again
      ? { ...JSON.parse(mine.get(id)), password }
      : { title: new URL(site).hostname.replace(/^www\./, ""), username, password, associations: [JSON.parse(website(site, false))] };
    const at = mine.save(again ? id : undefined, JSON.stringify(item), now());
    await ext.storage.session.set({ made: { ...known, [at]: site } });
    await keep();
    await touch();
    sync();
    return { id: at };
  },

  /// The username may have been typed, or changed, since.
  async named(site, { id }, sender) {
    if ((await made())[id] !== site) return;
    const username = await typedName(sender, site);
    const mine = need();
    const item = JSON.parse(mine.get(id));
    if (!username || item.username === username) return;
    mine.save(id, JSON.stringify({ ...item, username }), now());
    await keep();
    sync();
  },
};

async function offer(message, sender) {
  try {
    await ready();
    const site = asking(sender);
    if (!site) return { value: { offer: false } };
    return { value: (await offers[message.offer](site, message, sender)) ?? null };
  } catch (e) {
    return { error: String(e?.message ?? e) };
  }
}

onVault(async () => {
  for (const { id } of await ext.tabs.query({ active: true })) ext.tabs.sendMessage(id, { offer: "changed" }).catch(() => {});
});

// ---- the popup's requests ----

const { list } = commands;

Object.assign(commands, {
  list: async ({ tab, search }) => list({ url: tab === undefined ? "" : await tabUrl(tab), search }),

  /// `shown` is the origin the person agreed to, `add` whether for good.
  async fill({ tab, id, shown, add }) {
    if (add) {
      if (new URL(await tabUrl(tab)).origin !== shown) throw new Error("the page has moved to another site, so nothing was filled");
      need().associate(id, shown, now());
      await keep();
      sync();
    }
    return fill(tab, id, shown);
  },

  /// What's typed in the page's login form now, to start a new item from.
  async capture({ tab }) {
    const url = await tabUrl(tab);
    if (!/^https?:/.test(url)) return {};
    const [{ result }] = await inPage(tab, survey, [true], [0]);
    return { title: new URL(url).hostname.replace(/^www\./, ""), website: url, ...result?.typed };
  },

  promptAbout: prompt.about,
  promptAnswer: prompt.answer,
});

ext.runtime.onMessage.addListener((message, sender, reply) => {
  // Only our own pages get to do more than `offers`. Content scripts have our id
  // too, but not our address.
  if (sender.id !== ext.runtime.id) return false;
  const ours = sender.url?.startsWith(ext.runtime.getURL(""));
  if (!ours && sender.tab && Object.hasOwn(offers, message.offer)) {
    offer(message, sender).then(reply);
    return true;
  }
  if (!ours || !Object.hasOwn(commands, message.command)) return false;
  run(message).then(reply);
  return true;
});

// ---- time passing ----

ext.alarms.create("minute", { periodInMinutes: 1 });
ext.alarms.onAlarm.addListener(tick);

ext.idle.onStateChanged.addListener(async (state) => {
  await started;
  if (state === "locked") await lock();
});

ext.commands.onCommand.addListener(async (command, tab) => {
  if (command === "fill") await shortcut(tab ?? (await ext.tabs.query({ active: true, currentWindow: true }))[0]);
});
