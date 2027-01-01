// The icon in a password box, on a site nothing is saved for: offers a new
// password or pass phrase, types it, and has it saved. Runs apart from the
// page's own scripts, but in the same process, so background.js tells it only
// whether to offer, and what it has just made up.
(() => {
  const ext = globalThis.browser ?? globalThis.chrome;
  const SVG = "http://www.w3.org/2000/svg";

  const icons = new Map(); // a box's { host, button, card, gap }
  let offered = null; // what background.js last said: "locked" only in Safari, where the app can be asked to unlock
  let mine = null; // the login made here, so that another try changes that one
  let given = null; // what was last typed
  let saving = false; // when the answer to "ask" is about to change
  let timer = null;
  let over = false; // the extension was updated or removed

  async function send(offer, more = {}) {
    let answer;
    try {
      answer = await ext.runtime.sendMessage({ offer, id: mine, ...more });
    } catch {
      end();
    }
    if (!answer) throw new Error("Obscura isn't responding. Try reloading this page.");
    if (answer.error === "locked") again(); // since it last said
    if (answer.error) throw new Error(answer.error === "locked" ? "Obscura is locked." : answer.error[0].toUpperCase() + answer.error.slice(1));
    return answer.value;
  }

  function end() {
    over = true;
    watcher.disconnect();
    clearInterval(timer);
    for (const box of [...icons.keys()]) drop(box);
  }

  // ---- which boxes ----

  // In a dialog, or ours would be behind it.
  const home = (el) => el.closest("dialog[open], [popover]") ?? document.documentElement;
  const marks = (el) => el.getAttribute("autocomplete") ?? "";
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    return el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && !el.disabled && !el.readOnly && box.width >= 90 && box.height >= 16;
  };
  // A box that had an icon keeps it when the site shows what's in it. One too
  // short for a password wants a PIN.
  const suits = (el) => (el.type === "password" || (icons.has(el) && el.type === "text")) && !(el.maxLength >= 0 && el.maxLength < 8) && !/one-time-code|cc-/i.test(marks(el)) && shown(el);

  // For a new password, as far as the page shows. While it's locked there's no
  // knowing whether a login is saved, so only these get an icon.
  const fresh = (el) => {
    if (/new-password/i.test(marks(el))) return true;
    const near = [...document.querySelectorAll("input")].filter((other) => other.form === el.form && home(other) === home(el) && suits(other));
    return near.length > 1 && !near.some((other) => /current-password/i.test(marks(other)));
  };

  function look() {
    if (over) return;
    for (const box of icons.keys()) if (!box.isConnected || !suits(box)) drop(box);
    const all = [...document.querySelectorAll("input")];
    if (!all.some((el) => el.type === "password") && !icons.size) {
      clearInterval(timer);
      timer = null;
      return;
    }
    // Sites move and hide boxes in ways nothing reports.
    timer ??= setInterval(look, 500);
    const boxes = all.filter(suits);
    if (!boxes.length) return;
    if (offered === null) return ask();
    if (!offered) return [...icons.keys()].forEach(drop);
    for (const box of boxes) {
      if (offered === "locked" && !fresh(box)) {
        drop(box);
        continue;
      }
      if (!icons.has(box)) icons.set(box, draw(box));
      place(box);
    }
  }

  async function ask() {
    if (saving) return; // it asks when it's done
    offered ??= false; // until it says
    const answer = (await send("ask").catch(() => null))?.offer ?? false;
    if (saving) return;
    offered = answer;
    look();
  }

  function drop(box) {
    icons.get(box)?.host.remove();
    icons.delete(box);
  }

  // ---- drawing ----

  // Styles are set one by one: a page's policy can refuse style sheets, and
  // `important` keeps the page's own off the outermost element.
  const style = (el, values) => {
    for (const [name, value] of Object.entries(values)) el.style.setProperty(name, value);
    return el;
  };
  const make = (tag, values, ...inside) => {
    const el = style(document.createElement(tag), values);
    el.append(...inside);
    return el;
  };

  function draw(box) {
    const host = document.createElement("div");
    for (const [name, value] of Object.entries({ all: "initial", position: "fixed", "z-index": "2147483647" })) host.style.setProperty(name, value, "important");
    host.popover = "manual";
    const root = host.attachShadow({ mode: "closed" }); // the page can't see into it, or press what's in it
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    style(svg, { display: "block", width: "100%", height: "100%", fill: "none", stroke: "#2b8a78", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round" });
    for (const d of ["M8 11a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z", "M11.3 12.4L19 4.7M16 7.7l2.6 2.6", "M5.5 2.5v5M3 5h5"]) {
      const path = document.createElementNS(SVG, "path");
      path.setAttribute("d", d);
      svg.append(path);
    }
    const button = make("button", { all: "unset", display: "block", width: "100%", height: "100%", cursor: "pointer", "border-radius": "4px" }, svg);
    button.type = "button";
    button.tabIndex = -1; // it would come after everything else on the page
    button.title = button.ariaLabel = "New password, from Obscura";
    const icon = { host, button, card: null, gap: 6 };
    button.addEventListener("click", (event) => {
      if (!event.isTrusted) return;
      if (icon.card) close(icon);
      else open(box, icon);
    });
    root.append(button);
    // What's pressed here isn't the page's business, and the box keeps its focus.
    for (const type of ["pointerdown", "pointerup", "mousedown", "mouseup", "click"]) {
      host.addEventListener(type, (event) => {
        event.stopPropagation();
        if (type === "mousedown") event.preventDefault();
      });
    }
    icon.root = root;
    return icon;
  }

  /// In front of everything, where nothing around it can cut it off.
  function raise(host) {
    if (host.matches(":popover-open")) host.hidePopover();
    host.showPopover();
  }

  /// What's on top at a point, other than ours.
  const at = (x, y) => document.elementsFromPoint(x, y).find((el) => ![...icons.values()].some(({ host }) => host === el));

  function place(box) {
    const icon = icons.get(box);
    const { host } = icon;
    if (host.parentNode !== home(box)) home(box).append(host);
    if (!host.matches(":popover-open")) raise(host);
    const rect = box.getBoundingClientRect();
    const size = Math.min(22, rect.height - 4);
    const middle = rect.top + rect.height / 2;
    const top = at(rect.left + rect.width / 2, middle);
    // Under a banner or behind a menu. What sits right beside the box, such as its label, doesn't count.
    const covered = top && top !== box && !top.contains(box) && !box.parentElement?.parentElement?.contains(top);
    host.style.setProperty("display", covered && !icon.card ? "none" : "block", "important");
    // To the left of anything the site has put at that end, such as its own eye.
    let gap = 6;
    for (let i = 0; i < 4; i++) {
      const there = at(rect.right - gap - size / 2, middle);
      if (!there) {
        gap = icon.gap; // out of view
        break;
      }
      if (there === box || there.contains(box)) break;
      const next = rect.right - there.getBoundingClientRect().left + 4;
      if (next <= gap || next > rect.width / 2) break;
      gap = next;
    }
    icon.gap = gap;
    const want = { left: rect.right - gap - size, top: middle - size / 2 };
    const set = (name, value) => host.style.setProperty(name, `${value}px`, "important");
    set("width", size);
    set("height", size);
    set("left", want.left);
    set("top", want.top);
    // Inside something transformed, "fixed" isn't from the window's corner.
    const got = host.getBoundingClientRect();
    if (!covered && (Math.abs(got.left - want.left) > 1 || Math.abs(got.top - want.top) > 1)) {
      set("left", 2 * want.left - got.left);
      set("top", 2 * want.top - got.top);
    }
    if (icon.card) settle(icon);
  }

  // ---- the card ----

  const dark = () => matchMedia("(prefers-color-scheme: dark)").matches;

  function close(icon) {
    icon.card?.remove();
    icon.card = null;
  }

  function show(icon, ...inside) {
    close(icon);
    const night = dark();
    icon.card = make(
      "div",
      {
        position: "absolute", "box-sizing": "border-box", width: `${Math.min(330, innerWidth - 16)}px`, padding: "10px", "border-radius": "10px",
        border: `1px solid ${night ? "#34373d" : "#dedbd3"}`, background: night ? "#212327" : "#ffffff", color: night ? "#eceae4" : "#1c1d20",
        "box-shadow": "0 6px 24px rgb(0 0 0 / 0.28)", font: "14px/1.4 system-ui, sans-serif", "text-align": "left",
      },
      ...inside,
    );
    icon.card.setAttribute("role", "dialog");
    icon.card.ariaLabel = "New password, from Obscura";
    icon.root.append(icon.card);
    raise(icon.host); // above the other boxes' icons
    settle(icon);
  }

  /// Below the box, or above it if there's no room.
  function settle({ host, card }) {
    const around = host.getBoundingClientRect();
    const { width, height } = card.getBoundingClientRect();
    const left = Math.max(8, Math.min(around.right + 6 - width, innerWidth - width - 8));
    const below = around.bottom + 10;
    const top = below + height > innerHeight - 4 && around.top - 10 - height >= 4 ? around.top - 10 - height : below;
    style(card, { left: `${left - around.left}px`, top: `${top - around.top}px` });
  }

  const quiet = (text) => make("div", { color: dark() ? "#a3a198" : "#63625c", "font-size": "12.5px", margin: "2px 4px" }, text);
  const press = (values, run, ...inside) => {
    const button = make("button", { all: "unset", "box-sizing": "border-box", cursor: "pointer", "border-radius": "7px", ...values }, ...inside);
    button.type = "button";
    button.addEventListener("click", (event) => event.isTrusted && run());
    button.addEventListener("pointerenter", () => style(button, { background: dark() ? "#34373d" : "#eef4f2" }));
    button.addEventListener("pointerleave", () => style(button, { background: "none" }));
    return button;
  };

  async function open(box, icon) {
    for (const other of icons.values()) close(other);
    try {
      if (offered === "locked") {
        show(icon, quiet("Unlock Obscura, then come back here."));
        return await send("wake");
      }
      const boxes = together(box);
      const limits = boxes.map((el) => el.maxLength).filter((n) => n >= 0);
      const made = await send("make", limits.length ? { most: Math.min(...limits) } : {});
      const choice = (name, text) =>
        text &&
        press(
          { display: "block", width: "100%", padding: "7px 8px" },
          () => use(box, icon, text),
          make("div", { "font-weight": "600" }, name),
          make("div", { font: "13px/1.4 ui-monospace, monospace", "overflow-wrap": "anywhere" }, text),
        );
      const again = press({ padding: "5px 8px", color: dark() ? "#7fd1bf" : "#1f5c52" }, () => open(box, icon), "Make others");
      show(icon, ...[choice("Password", made.password), choice("Pass phrase", made.phrase)].filter(Boolean), quiet("The one you choose is saved in Obscura for this site."), again);
    } catch (e) {
      show(icon, quiet(e.message));
    }
  }

  /// The box, and the others that want the same: "type it again".
  function together(box) {
    const near = [...document.querySelectorAll("input")].filter((el) => el !== box && el.form === box.form && home(el) === home(box) && suits(el));
    const old = (el) => /current-password/i.test(marks(el)) || /old|current/i.test(`${el.name} ${el.id}`);
    return [box, ...near.filter((el) => !old(el) && (!el.value || el.value === given || /new-password/i.test(marks(el))))];
  }

  async function use(box, icon, text) {
    const boxes = together(box);
    saving = true;
    try {
      mine = (await send("use", { password: text })).id; // saved before the site has it
    } catch (e) {
      return show(icon, quiet(e.message));
    } finally {
      saving = false;
    }
    given = text;
    for (const el of boxes) {
      el.focus();
      el.value = text;
      el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText", data: text }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    }
    const kept = boxes.every((el) => el.value === text);
    show(icon, quiet(kept ? "Saved in Obscura, and typed here." : "Saved in Obscura, but this site changed what was typed. Copy it from Obscura instead."));
    const { card } = icon;
    if (kept) setTimeout(() => icon.card === card && close(icon), 2500);
  }

  // ---- what happens in the page ----

  // The username may be typed after the password.
  document.addEventListener("change", (event) => {
    if (mine && event.isTrusted && event.target.matches?.("input") && event.target.type !== "password") send("named").catch(() => {});
  }, true);
  addEventListener("pointerdown", (event) => {
    for (const icon of icons.values()) if (icon.card && event.target !== icon.host) close(icon);
  }, true);
  addEventListener("keydown", (event) => {
    if (event.key === "Escape") for (const icon of icons.values()) close(icon);
  }, true);

  let waiting = false;
  const soon = () => {
    if (waiting || !timer) return;
    waiting = true;
    requestAnimationFrame(() => {
      waiting = false;
      look();
    });
  };
  addEventListener("scroll", soon, { capture: true, passive: true });
  addEventListener("resize", soon);

  // The vault was locked, unlocked or changed.
  const again = () => timer && !over && ask();
  ext.runtime.onMessage.addListener((message) => {
    if (message?.offer === "changed") again();
  });
  document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && again());
  // Back from unlocking the app, which has no way to say so.
  addEventListener("focus", (event) => event.target === window && offered === "locked" && again());

  // Only until there's a password box: then the timer takes over.
  let due = null;
  const watcher = new MutationObserver(() => {
    if (timer || due) return;
    due = setTimeout(() => {
      due = null;
      look();
    }, 200);
  });
  watcher.observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ["type"] });
  look();
})();
