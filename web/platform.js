// Where core.js keeps things in the web app. extension/src/platform.js is the
// extension's.

/// The unlocked keys live only in this page: closing or reloading it locks.
const area = (load, store) => {
  const held = load();
  return {
    async get(names) {
      return structuredClone(Object.fromEntries([names].flat().filter((n) => n in held).map((n) => [n, held[n]])));
    },
    async set(values) {
      Object.assign(held, structuredClone(values));
      store?.(held);
    },
    async remove(names) {
      for (const name of [names].flat()) delete held[name];
      store?.(held);
    },
    async clear() {
      for (const name in held) delete held[name];
      store?.(held);
    },
  };
};

const NAME = "obscura";
// On a computer that isn't the person's own, nothing is written at all.
let remembered = localStorage.getItem(NAME) !== null;

export const memory = area(() => ({}));
export const disk = area(
  () => JSON.parse(localStorage.getItem(NAME) ?? "{}"),
  (held) => {
    if (remembered && held.profile) localStorage.setItem(NAME, JSON.stringify(held));
    else localStorage.removeItem(NAME);
  },
);

export function remember(yes) {
  remembered = yes;
  if (yes) worker();
}

let started = false;

/// So that the page itself opens when the server can't be reached.
export function worker() {
  if (started) return; // a policy can only be made once, and a refused form is sent again
  started = true;
  const policy = globalThis.trustedTypes?.createPolicy("obscura", { createScriptURL: () => "/sw.js" });
  navigator.serviceWorker?.register(policy ? policy.createScriptURL("") : "/sw.js").catch(() => {});
}

export async function prepare() {
  if (remembered) worker();
}

const listeners = [];
export const onStatus = (f) => listeners.push(f);
export const changed = async () => listeners.forEach((f) => f());
