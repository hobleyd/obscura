// The unlocked vault, and everything that isn't particular to an extension or
// to the web app: unlocking, syncing, items. platform.js says where each keeps
// things. Pages only draw what this tells them.

import { changed, disk, memory, prepare } from "./platform.js";
import init, { Join, Obscura, breach_query, check_id, generate, origin, recipe, totp, website } from "./wasm/obscura.js";

const FULL_UNLOCK = 14 * 24 * 3600; // then the password again, whatever happens
const DEFAULTS = { lockAfter: 15, recipe: "" }; // the core has the usual recipe

export let vault = null; // Obscura, while unlocked
export let troubled = false; // what the toolbar's "!" says
const watchers = [];
/// Calls `f` after the vault changes, locks or unlocks, or `troubled` changes.
export const onVault = (f) => watchers.push(f);
const tell = () => watchers.forEach((f) => f());
let importing = false;
export const now = () => Math.floor(Date.now() / 1000);

// ---- starting, unlocking, locking ----

// `disk` has the profile (contents sealed) and settings. `memory` never touches
// a disk: it has the unlocked keys, because browsers unload idle extensions.
async function start() {
  await init({ module_or_path: new URL("./wasm/obscura_bg.wasm", import.meta.url) });
  await prepare();
  const { profile } = await disk.get("profile");
  const { session } = await memory.get("session");
  if (profile && session && !(await expired())) vault = Obscura.resume(profile, session.keys);
  else await lock();
  await showStatus();
}
export const started = start();

/// Before anything that uses the vault. The clock is checked here as well as
/// every minute, since no timer runs while a computer sleeps.
export async function ready() {
  await started;
  if (vault && (await expired())) await lock();
}

export async function settings() {
  return { ...DEFAULTS, ...(await disk.get("settings")).settings };
}

async function chosen() {
  const now = await settings();
  return { ...now, recipe: JSON.parse(recipe(now.recipe)) };
}

async function expired() {
  const { session, times } = await memory.get(["session", "times"]);
  if (!session || !times) return true;
  const { lockAfter } = await settings();
  return now() - session.unlocked > FULL_UNLOCK || (lockAfter > 0 && now() - times.used > lockAfter * 60);
}

async function unlocked(opened) {
  vault = opened;
  const at = now();
  await memory.set({ session: { keys: opened.session(), unlocked: at }, times: { used: at, verified: at } });
  await keep();
}

export async function touch(changes = {}) {
  // Apart from the keys, so that this can't put them back after a lock.
  const { times } = await memory.get("times");
  await memory.set({ times: { verified: 0, ...times, used: now(), ...changes } });
}

export async function lock() {
  vault?.free();
  vault = null;
  importing = false;
  troubled = false; // until the next sync says
  await memory.remove(["session", "times", "plan", "made"]);
  tell();
}

export async function keep() {
  await disk.set({ profile: vault.profile() });
  tell();
}

export function need() {
  if (!vault) throw new Error("locked");
  return vault;
}

// ---- the server ----

class ServerError extends Error {
  constructor(status, code) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

async function request(server, method, path, { body, token, wait = 20000 } = {}) {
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
      signal: AbortSignal.timeout(wait),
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

/// What Have I Been Pwned says about a new master password, given 5 of the 40
/// digits of its hash. The core refuses weak ones first, reads the answer, and
/// won't go on without one.
async function breaches(password) {
  const url = `https://api.pwnedpasswords.com/range/${breach_query(password)}`;
  try {
    const answer = await fetch(url, {
      headers: { "Add-Padding": "true" },
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(10000),
    });
    return answer.ok ? await answer.text() : "";
  } catch {
    return "";
  }
}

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
  const fresh = await signIn(server, mine).catch(async (e) => {
    if (e.code !== "sign_in_failed") throw e;
    const { account } = JSON.parse(mine.kit());
    if (mine.is_current(await request(server, "GET", `/accounts/${account}`))) throw e;
    throw new Error("account_changed"); // the keys, on another device
  });
  if (vault !== mine) throw new Error("locked");
  mine.set_token(fresh);
  await keep();
  return request(server, method, path, { body, token: fresh });
}

let syncing = null;
let again = false;
let changing = false; // the keys, which a sync would upset

/// One at a time. A change made during a sync gets another after it.
export function sync() {
  if (changing) return Promise.resolve();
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
      if (mine.saw_devices(await asMe("GET", "/devices"))) await keep();
      if (vault !== mine) return;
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
    const last = (await memory.get("status")).status;
    const offline = e instanceof ServerError && (e.status === 0 || e.status >= 500 || e.status === 429);
    status = { online: !offline, at: last?.at ?? null, problem: offline ? null : String(e.message ?? e) };
  }
  await memory.set({ status });
  await showStatus();
}

async function showStatus() {
  const { status } = await memory.get("status");
  const trouble = status && (!status.online || (status.problem && status.problem !== "conflict"));
  troubled = Boolean(vault && (trouble || newcomers().length));
  await changed(troubled);
  tell();
}

const newcomers = () => (vault ? JSON.parse(vault.new_devices()) : []);

// ---- new keys ----

/// Waits for any sync, so that nothing else is changing the vault, and has the
/// latest of it.
async function upToDate() {
  await sync();
  const { status } = await memory.get("status");
  if (!status.online) throw new Error("unreachable");
  if (status.problem && status.problem !== "conflict") throw new Error(status.problem);
}

async function changeKeys(plan) {
  if (changing) throw new Error("the keys are being changed already");
  for (let tries = 0; ; tries++) {
    await upToDate();
    const mine = need();
    changing = true;
    try {
      const challenge = await request(serverOf(mine), "POST", "/challenge", { body: mine.challenge() });
      await asMe("PUT", "/account", mine.rotate(plan, challenge));
      if (vault !== mine) throw new Error("locked");
      mine.rotated();
      await unlocked(mine);
      break;
    } catch (e) {
      if (e.status !== 409 || tries >= 5) throw e; // or another device got in first
    } finally {
      changing = false;
    }
  }
  await memory.remove("plan");
  sync();
}

/// For a browser that was here before the keys changed on another device. False
/// if they haven't.
async function renew(password, secret, wait) {
  const { profile } = await disk.get("profile");
  const { server, record } = JSON.parse(profile);
  const latest = await request(server, "GET", `/accounts/${record.account}`, { wait });
  if (vault ? vault.is_current(latest) : Obscura.same_record(profile, latest)) return false;
  const join = Join.renew(profile, latest, secret, password);
  const token = await signIn(server, join);
  const joined = join.finish(await request(server, "GET", "/vaults", { token }), token);
  joined.apply(await request(server, "GET", `/vaults/${joined.vault()}?since=0`, { token }));
  vault?.free();
  await unlocked(joined);
  sync();
  return true;
}

// ---- what pages can ask for ----

export const commands = {
  async state() {
    const { profile } = await disk.get("profile");
    const { status } = await memory.get("status");
    return { ready: Boolean(profile), unlocked: Boolean(vault), unsent: vault?.unsent() ?? 0, newcomers: newcomers(), status, settings: await chosen() };
  },

  async create({ server, invite, password, device }) {
    await fresh();
    const address = origin(server);
    const made = Obscura.create(address, invite, password, await breaches(password), device);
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
    const { profile } = await disk.get("profile");
    let opened;
    try {
      opened = Obscura.unlock(profile, password);
    } catch (wrong) {
      // Or right, but changed on another device since this one last looked.
      let changed = false;
      try {
        changed = await renew(password, "", 4000);
      } catch (e) {
        if (!(e instanceof ServerError)) throw new Error("account_changed");
      }
      if (changed) return;
      throw wrong;
    }
    await unlocked(opened);
    sync();
  },

  /// Catches up with keys changed elsewhere. `secret` is empty unless there's a
  /// new kit.
  async renew({ password, secret }) {
    if (!(await renew(password, secret ?? ""))) throw new Error("the keys haven't changed");
  },

  /// Makes new keys: for a new master password, or to shut out other devices.
  /// With a new secret key nothing changes until `finishKeys`: gives the new kit.
  async changeKeys({ password, next, replace }) {
    if (!need().check_password(password)) throw new Error("wrong password");
    const wanted = next || password;
    const plan = need().plan(password, wanted, wanted === password ? "" : await breaches(wanted), Boolean(replace));
    if (!replace) return changeKeys(plan);
    await memory.set({ plan });
    return JSON.parse(vault.planned_kit(plan));
  },

  async finishKeys() {
    const { plan } = await memory.get("plan");
    if (!plan) throw new Error("this took too long, so nothing was changed. Start again, and throw away the kit you just printed");
    await changeKeys(plan);
  },

  async knowDevice({ device }) {
    need().know_device(device);
    await keep();
    await showStatus();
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
    await disk.remove("profile");
    await memory.clear();
    await showStatus();
  },

  list({ url = "", search }) {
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

  folders: () => JSON.parse(need().folders()),

  async file({ ids, folder }) {
    need().file(JSON.stringify(ids), folder, now());
    await keep();
    sync();
  },

  async renameFolder({ from, to }) {
    need().rename_folder(from, to, now());
    await keep();
    sync();
  },

  async delete({ ids }) {
    need().delete(JSON.stringify(ids));
    await keep();
    sync();
  },

  generate: async ({ phrase }) => generate((await settings()).recipe, Boolean(phrase)),
  website: ({ address, exact }) => JSON.parse(website(address, exact)),
  totp: ({ text }) => JSON.parse(totp(text)),

  async preview({ file, password }) {
    const bytes = Uint8Array.from(atob(file), (c) => c.charCodeAt(0));
    const summary = JSON.parse(need().preview(bytes, password));
    importing = true;
    return summary;
  },

  async import({ homes }) {
    if (!importing) throw new Error("choose a file first");
    const count = need().import(JSON.stringify(homes), now());
    importing = false;
    await keep();
    await sync();
    return count;
  },

  devices: async () => JSON.parse(await asMe("GET", "/devices")),

  /// Changes those given, and says what all of them are now.
  async settings({ lockAfter, recipe: wanted }) {
    const next = await settings();
    if (lockAfter !== undefined) next.lockAfter = Number(lockAfter);
    if (![0, 1, 5, 15, 60, 240].includes(next.lockAfter)) throw new Error("unexpected data");
    if (wanted) next.recipe = recipe(JSON.stringify(wanted));
    await disk.set({ settings: next });
    return chosen();
  },
};

async function fresh() {
  if ((await disk.get("profile")).profile) throw new Error("this browser is already set up");
}

// What pages ask by themselves, which doesn't mean someone is there.
const IDLE = ["state", "codes", "promptAbout"];

/// Runs a command. The caller has checked that it came from our own page.
export async function run({ command, ...args }) {
  try {
    await ready();
    if (vault && !IDLE.includes(command)) await touch();
    return { value: await commands[command](args) };
  } catch (e) {
    return { error: String(e?.message ?? e) };
  }
}

/// To be called every minute.
export async function tick() {
  await ready();
  if (!vault) return;
  const { status, ticks = 0 } = await memory.get(["status", "ticks"]);
  await memory.set({ ticks: ticks + 1 });
  // Every minute while something is wrong or waiting, otherwise every five.
  if (!status?.online || vault.unsent() || ticks % 5 === 0) await sync();
}
