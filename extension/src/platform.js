// Where core.js keeps things in an extension. web/platform.js is the web app's.

const ext = globalThis.browser ?? globalThis.chrome;

export const disk = ext.storage.local;
export const memory = ext.storage.session;

/// Content scripts have no use for either. Firefox can't yet say so for `local`.
export async function prepare() {
  await memory.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
  await disk.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
}

export async function changed(trouble) {
  await ext.action.setBadgeText({ text: trouble ? "!" : "" });
  await ext.action.setBadgeBackgroundColor({ color: "#b45309" });
  await ext.action.setTitle({ title: trouble ? "Obscura: can't sync, using the saved copy" : "Obscura" });
}
