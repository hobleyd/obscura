// What popup.js needs, in the web app: core.js runs in the page itself.

import { commands, lock, run, tick, vault } from "./core.js";
import { onStatus, remember } from "./platform.js";

export const web = true;
export const inTab = true;
export const view = null;
export const page = undefined;
export const open = undefined;

for (const name of ["create", "join"]) {
  const original = commands[name];
  commands[name] = ({ remember: yes, ...args }) => {
    remember(yes === "on");
    return original(args);
  };
}

export const ask = run;

/// Tells popup.js when the list may have changed, the vault has locked, or (with
/// a reason) this page is finished.
export function onChange(tell) {
  let open = false;
  const look = () => {
    const was = open;
    open = Boolean(vault);
    if (was || open) tell(!open);
  };
  onStatus(look);
  setInterval(async () => {
    const was = Boolean(vault);
    await tick();
    if (was && !vault) look();
  }, 60_000);

  // Two copies of this page would undo each other's changes: the newest wins.
  navigator.locks.request("obscura", { steal: true }, () => new Promise(() => {})).catch(async () => {
    await lock();
    tell(true, "Obscura is open in another tab. Reload this one to use it here instead.");
  });
}
