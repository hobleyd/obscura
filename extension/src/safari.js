// All there is to the Safari extension besides offer.js. It never has the vault
// or a key: the Mac app decides and saves, and this says which site is asking.

import { asking, typedName } from "./sender.js";

const ext = globalThis.browser ?? globalThis.chrome;
const offers = ["ask", "make", "use", "named", "wake"];

async function answer(message, sender) {
  try {
    const site = asking(sender);
    if (!site) return { value: { offer: false } };
    const { offer, id, most, password } = message;
    const username = ["use", "named"].includes(offer) ? await typedName(sender, site) : undefined;
    // Safari gives it to this extension's own half of the app, whatever the name.
    const { text } = await ext.runtime.sendNativeMessage("obscura", { text: JSON.stringify({ offer, site, id, most, password, username }) });
    return JSON.parse(text);
  } catch (e) {
    return { error: String(e?.message ?? e) };
  }
}

ext.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== ext.runtime.id || !sender.tab || !offers.includes(message?.offer)) return false;
  answer(message, sender).then(reply);
  return true;
});
