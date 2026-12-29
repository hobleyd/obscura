// What popup.js and prompt.js need from an extension. web/host.js is the web app's.

const ext = globalThis.browser ?? globalThis.chrome;
const params = new URLSearchParams(location.search);

export const web = false;

/// In a tab for what needs more room, or outlives a popup.
export const inTab = params.has("tab") || params.has("view");
export const view = params.get("view");

/// The page to fill: the one behind the popup, or none in a tab of our own.
export const page = params.has("tab")
  ? Number(params.get("tab"))
  : inTab
    ? undefined
    : (await ext.tabs.query({ active: true, currentWindow: true }))[0]?.id;

export const ask = (message) => ext.runtime.sendMessage(message);

export async function open(view) {
  await ext.tabs.create({ url: ext.runtime.getURL(`popup.html?view=${view}`) });
  if (!inTab) window.close();
}

/// Only the web app stays open long enough to need telling.
export function onChange() {}
