// Who is asking, for background.js and safari.js: in the browser's words, never
// the page's.

import { survey } from "./fill.js";

const ext = globalThis.browser ?? globalThis.chrome;

/// The site a content script is in. None for someone else's page inside another.
export function asking({ frameId, origin, tab, url }) {
  const site = origin ?? new URL(url).origin;
  return /^https?:/.test(site) && (frameId === 0 || new URL(tab.url).origin === site) ? site : null;
}

/// The username typed there so far.
export async function typedName({ tab, frameId }, site) {
  const [{ result }] = await ext.scripting.executeScript({ target: { tabId: tab.id, frameIds: [frameId] }, func: survey, args: [true] });
  return result?.origin === site ? result.typed.username.slice(0, 300) : "";
}
