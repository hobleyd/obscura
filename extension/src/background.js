// The only part that holds the unlocked vault, talks to the server or answers
// passkey requests. Pages and content scripts are not trusted with anything
// they don't need; popup.js and prompt.js only draw what this tells them.

import init, { Join, Obscura, check_id, generate, may_use, origin, totp, website } from "./wasm/obscura.js";
import { fillCode, fillLogin, survey } from "./fill.js";

const ext = globalThis.browser ?? globalThis.chrome;

const FULL_UNLOCK = 14 * 24 * 3600; // then the password again, whatever happens
const VERIFIED = 5 * 60; // how long typing the password counts as proving who you are
const DEFAULTS = { lockAfter: 15 };

let vault = null; // Obscura, while unlocked
let importing = false;
const now = () => Math.floor(Date.now() / 1000);

// ---- starting, unlocking, locking ----

// storage.local is on disk: the profile (contents sealed) and settings.
// storage.session is in memory only and closed to content scripts: the
// unlocked keys, because browsers unload this page when it's idle.
async function start() {
  await init({ module_or_path: ext.runtime.getURL("wasm/obscura_bg.wasm") });
  // Content scripts have no use for either. Firefox can't yet say so for local.
  await ext.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
  await ext.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
  const { profile } = await ext.storage.local.get("profile");
  const { session } = await ext.storage.session.get("session");
  if (profile && session && !(await expired())) vault = Obscura.resume(profile, session.keys);
  else await lock();
  await showStatus();
}
const started = start();

/// Before anything that uses the vault. The clock is checked here as well as
/// every minute, since no timer runs while a computer sleeps.
async function ready() {
  await started;
  if (vault && (await expired())) await lock();
}

async function settings() {
  return { ...DEFAULTS, ...(await ext.storage.local.get("settings")).settings };
}

async function expired() {
  const { session, times } = await ext.storage.session.get(["session", "times"]);
  if (!session || !times) return true;
  const { lockAfter } = await settings();
  return now() - session.unlocked > FULL_UNLOCK || (lockAfter > 0 && now() - times.used > lockAfter * 60);
}

async function unlocked(opened) {
  vault = opened;
  const at = now();
  await ext.storage.session.set({ session: { keys: opened.session(), unlocked: at }, times: { used: at, verified: at } });
  await keep();
}

async function touch(changes = {}) {
  // Apart from the keys, so that this can't put them back after a lock.
  const { times } = await ext.storage.session.get("times");
  await ext.storage.session.set({ times: { verified: 0, ...times, used: now(), ...changes } });
}

async function lock() {
  vault?.free();
  vault = null;
  importing = false;
  await ext.storage.session.remove(["session", "times"]);
}

const keep = () => ext.storage.local.set({ profile: vault.profile() });

function need() {
  if (!vault) throw new Error("locked");
  return vault;
}

// ---- the server ----

class ServerError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}

async function request(server, method, path, { body, token } = {}) {
  let answer;
  try {
    answer = await fetch(`${server}/api/v1${path}`, {
      method,
      body,
      headers: {
        ...(body && { "Content-Type": "application/json" }),
        ...(token && { Authorization: `Bearer ${token}` }),
      },
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(20000),
    });
  } catch {
    throw new ServerError(0, "unreachable");
  }
  const text = await answer.text();
  if (answer.ok) return text;
  let code = `error ${answer.status}`;
  try {
    code = JSON.parse(text).error;
  } catch {}
  throw new ServerError(answer.status, code);
}

const serverOf = (v) => JSON.parse(v.kit()).server;

async function signIn(server, who) {
  const challenge = await request(server, "POST", "/challenge", { body: who.challenge() });
  return JSON.parse(await request(server, "POST", "/sign-in", { body: who.sign_in(challenge) })).token;
}

/// With this device's session, signing in again if it has run out.
async function asMe(method, path, body) {
  const mine = need();
  const server = serverOf(mine);
  const token = mine.token();
  if (token) {
    try {
      return await request(server, method, path, { body, token });
    } catch (e) {
      if (e.status !== 401) throw e;
    }
  }
  const fresh = await signIn(server, mine);
  if (vault !== mine) throw new Error("locked");
  mine.set_token(fresh);
  await keep();
  return request(server, method, path, { body, token: fresh });
}

let syncing = null;
let again = false;

/// One at a time. A change made during a sync gets another after it.
function sync() {
  if (syncing) {
    again = true;
    return syncing;
  }
  syncing = (async () => {
    do {
      again = false;
      await syncOnce();
    } while (again && vault);
  })().finally(() => (syncing = null));
  return syncing;
}

async function syncOnce() {
  const mine = vault;
  if (!mine) return;
  let status = { online: true, at: now(), problem: null };
  try {
    for (let tries = 0; ; tries++) {
      const path = `/vaults/${mine.vault()}`;
      const contents = await asMe("GET", `${path}?since=${mine.version()}`);
      if (vault !== mine) return;
      const conflicts = mine.apply(contents);
      await keep();
      if (conflicts) status.problem = "conflict";
      const commit = mine.commit();
      if (!commit) break;
      try {
        await asMe("POST", `${path}/commits`, commit);
      } catch (e) {
        if (e.status === 409 && tries < 5) continue; // another device got in first
        throw e;
      }
      if (vault !== mine) return;
      mine.committed();
      await keep();
      break;
    }
  } catch (e) {
    if (vault !== mine) return;
    const last = (await ext.storage.session.get("status")).status;
    const offline = e instanceof ServerError && (e.status === 0 || e.status >= 500 || e.status === 429);
    status = { online: !offline, at: last?.at ?? null, problem: offline ? null : String(e.message ?? e) };
  }
  await ext.storage.session.set({ status });
  await showStatus();
}

async function showStatus() {
  const { status } = await ext.storage.session.get("status");
  const trouble = vault && status && (!status.online || (status.problem && status.problem !== "conflict"));
  await ext.action.setBadgeText({ text: trouble ? "!" : "" });
  await ext.action.setBadgeBackgroundColor({ color: "#b45309" });
  await ext.action.setTitle({ title: trouble ? "Obscura: can't sync, using the saved copy" : "Obscura" });
}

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

/// Fills an item's login, or its code where only that is asked for. Only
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
  for (const { frameId, result } of await inPage(tabId, survey)) {
    if (!result || !(mine.is_for(id, result.origin) || result.origin === shown)) continue;
    // Each checks its origin again: the frame may have moved on since.
    let done = false;
    if (result.login) {
      const args = [result.origin, item.username ?? "", item.password ?? ""];
      done = (await inPage(tabId, fillLogin, args, [frameId]))[0]?.result;
    } else if (result.code && item.totp?.length) {
      const [{ code }] = JSON.parse(mine.codes(id, now()));
      done = (await inPage(tabId, fillCode, [result.origin, code], [frameId]))[0]?.result;
    }
    if (done) filled++;
  }
  return { filled };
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

  const id = crypto.randomUUID();
  const done = new Promise((resolve) =>
    asks.set(id, { port, kind, options, site, tab: sender.tab.id, resolve, window: null }),
  );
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

async function verifiedRecently() {
  const { times } = await ext.storage.session.get("times");
  return Boolean(vault && times && now() - times.verified < VERIFIED);
}

const prompt = {
  async about({ id }) {
    const ask = asks.get(id);
    if (!ask) throw new Error("this request is over");
    const { kind, options, site } = ask;
    const about = { kind, site, user: options.userName, locked: !vault };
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

// ---- the popup's requests ----

const commands = {
  async state() {
    const { profile } = await ext.storage.local.get("profile");
    const { status } = await ext.storage.session.get("status");
    return { ready: Boolean(profile), unlocked: Boolean(vault), unsent: vault?.unsent() ?? 0, status, settings: await settings() };
  },

  async create({ server, invite, password, device }) {
    await fresh();
    const address = origin(server);
    const made = Obscura.create(address, invite, password, device);
    try {
      await request(address, "POST", "/register", { body: made.register() });
    } catch (e) {
      made.free();
      throw e;
    }
    await unlocked(made);
    sync();
    return JSON.parse(vault.kit());
  },

  async join({ server, account, secret, password, device }) {
    await fresh();
    const address = origin(server);
    const record = await request(address, "GET", `/accounts/${check_id(account)}`);
    const join = new Join(address, record, secret, password, device);
    const token = await signIn(address, join);
    const vaults = await request(address, "GET", "/vaults", { token });
    const joined = join.finish(vaults, token);
    joined.apply(await request(address, "GET", `/vaults/${joined.vault()}?since=0`, { token }));
    await unlocked(joined);
    sync();
  },

  async unlock({ password }) {
    const { profile } = await ext.storage.local.get("profile");
    await unlocked(Obscura.unlock(profile, password));
    sync();
  },

  lock,
  sync,

  async kit({ password }) {
    if (!need().check_password(password)) throw new Error("wrong password");
    return JSON.parse(vault.kit());
  },

  /// Removes this account from this browser. The server's copy is untouched.
  async forget({ password }) {
    if (!need().check_password(password)) throw new Error("wrong password");
    await lock();
    await ext.storage.local.remove("profile");
    await ext.storage.session.clear();
    await showStatus();
  },

  async list({ tab, search }) {
    const url = tab === undefined ? "" : await tabUrl(tab);
    return { rows: JSON.parse(need().list(url, search)), host: /^https?:/.test(url) ? new URL(url).host : null };
  },

  get: ({ id }) => JSON.parse(need().get(id)),
  codes: ({ id }) => JSON.parse(need().codes(id, now())),

  async save({ id, item }) {
    const saved = need().save(id, JSON.stringify(item), now());
    await keep();
    sync();
    return saved;
  },

  async delete({ id }) {
    need().delete(id);
    await keep();
    sync();
  },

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

  generate: ({ length, symbols }) => generate(length, symbols),
  website: ({ address, exact }) => JSON.parse(website(address, exact)),
  totp: ({ text }) => JSON.parse(totp(text)),

  async preview({ file, password }) {
    const bytes = Uint8Array.from(atob(file), (c) => c.charCodeAt(0));
    const summary = JSON.parse(need().preview(bytes, password));
    importing = true;
    return summary;
  },

  async import({ joined }) {
    if (!importing) throw new Error("choose a file first");
    const count = need().import(JSON.stringify(joined), now());
    importing = false;
    await keep();
    await sync();
    return count;
  },

  devices: async () => JSON.parse(await asMe("GET", "/devices")),
  signOut: ({ device }) => asMe("DELETE", `/devices/${check_id(device)}`),

  async settings({ lockAfter }) {
    const value = Number(lockAfter);
    if (![0, 1, 5, 15, 60, 240].includes(value)) throw new Error("unexpected data");
    await ext.storage.local.set({ settings: { lockAfter: value } });
  },

  promptAbout: prompt.about,
  promptAnswer: prompt.answer,
};

async function fresh() {
  if ((await ext.storage.local.get("profile")).profile) throw new Error("this browser is already set up");
}

// What pages ask by themselves, which doesn't mean someone is there.
const IDLE = ["state", "codes", "promptAbout"];

ext.runtime.onMessage.addListener((message, sender, reply) => {
  // Only our own pages. Content scripts have our id too, but not our address.
  const ours = sender.id === ext.runtime.id && sender.url?.startsWith(ext.runtime.getURL(""));
  if (!ours || !Object.hasOwn(commands, message.command)) return false;
  (async () => {
    await ready();
    if (vault && !IDLE.includes(message.command)) await touch();
    return commands[message.command](message);
  })().then(
    (value) => reply({ value }),
    (e) => reply({ error: String(e?.message ?? e) }),
  );
  return true;
});

// ---- time passing ----

ext.alarms.create("minute", { periodInMinutes: 1 });
ext.alarms.onAlarm.addListener(async () => {
  await ready();
  if (!vault) return;
  const { status } = await ext.storage.session.get("status");
  // Every minute while something is wrong or waiting, otherwise every five.
  const { tick = 0 } = await ext.storage.session.get("tick");
  await ext.storage.session.set({ tick: tick + 1 });
  if (!status?.online || vault.unsent() || tick % 5 === 0) await sync();
});

ext.idle.onStateChanged.addListener(async (state) => {
  await started;
  if (state === "locked") await lock();
});

ext.commands.onCommand.addListener(async (command, tab) => {
  if (command === "fill") await shortcut(tab ?? (await ext.tabs.query({ active: true, currentWindow: true }))[0]);
});
