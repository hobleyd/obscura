#!/usr/bin/env python3
"""The Safari extension's own code, in Firefox, with a stand-in for the Mac app.
The app's side is tested by scripts/test-swift-engine.sh, and the icon by flow.py."""

import http.server, json, pathlib, shutil, subprocess, threading

import drivers, flow
from drivers import ROOT, until

APP = """
const ext = globalThis.browser;
globalThis.heard = []; globalThis.app = { locked: true, saved: false };
ext.runtime.sendNativeMessage = async (_, { text }) => {
  const m = JSON.parse(text); heard.push(m);
  const say = (answer) => ({ text: JSON.stringify(answer) });
  if (m.offer === "ask") return say({ value: { offer: app.locked ? "locked" : !app.saved || m.id === "one" } });
  if (m.offer === "wake") return say({ value: null });
  if (app.locked) return say({ error: "locked" });
  if (m.offer === "make") return say({ value: { password: "made-up-password", phrase: "one-two-three-four" } });
  if (m.offer === "use") { app.saved = true; return say({ value: { id: "one" } }); }
  return say({ value: null });
};
ext.runtime.onMessage.addListener((m, sender, reply) => {
  if (!m.test) return false;
  Object.assign(app, m.test); reply({ heard }); return true;
});
"""


def main():
    built = ROOT / "target/extension/safari-test"
    subprocess.run([ROOT / "scripts/build-safari.sh", built], check=True)
    manifest = json.loads((built / "manifest.json").read_text())
    manifest["background"] = {"scripts": ["app.js", "safari.js"], "type": "module"}
    manifest["browser_specific_settings"] = {"gecko": {"id": drivers.Firefox.ID}}
    manifest["permissions"].append("tabs")
    (built / "manifest.json").write_text(json.dumps(manifest))
    (built / "app.js").write_text(APP)
    (built / "test.html").write_text("<!doctype html><title>Test</title>")

    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), flow.Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    here = f"http://localhost:{site.server_port}"
    browser = drivers.Firefox(built)
    try:
        popup = browser.open(browser.base + "test.html")
        app = lambda **now: browser.run(popup, "return (await browser.runtime.sendMessage({ test: args[0] })).heard", now)
        tab = lambda page: browser.run(popup, "return (await browser.tabs.query({})).find((t) => t.url === args[0]).id", browser.run(page, "return location.href"))

        def icons(page):
            return browser.run(popup, """const [{ result }] = await browser.scripting.executeScript({ target: { tabId: args[0] }, func: () => {
              const middle = (el) => { const b = el.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; };
              return [...document.querySelectorAll("div")].map((h) => [h, h.openOrClosedShadowRoot]).filter(([, r]) => r).map(([h, r]) => ({ at: middle(h),
                text: r.querySelector("[role=dialog]")?.innerText ?? "", buttons: [...r.querySelectorAll("[role=dialog] button")].map((b) => middle(b)) })); } });
              return result;""", tab(page))

        settle = lambda page: browser.run(page, "await new Promise((r) => setTimeout(r, 1500))")
        says = lambda page, text: until(text, lambda: next((i for i in icons(page) if text in i["text"]), None))

        print("  locked: only where a new password is wanted", flush=True)
        page = browser.open(here + "/login")
        settle(page)
        assert icons(page) == [], icons(page)
        browser.goto(page, here + "/signup")
        found = until("the icon", lambda: icons(page))
        assert len(found) == 1, found
        browser.click_at(page, *found[0]["at"])
        says(page, "Unlock Obscura")
        until("the app to be asked", lambda: app()[-1]["offer"] == "wake")

        print("  unlocked: make one, and say who's asking", flush=True)
        app(locked=False)
        browser.click(page, "[name=email]")
        flow.type_keys(browser, page, "new@example.com")
        browser.run(page, "dispatchEvent(new Event('focus'))")
        until("it to ask again", lambda: app()[-1]["offer"] == "ask")
        settle(page)
        browser.click_at(page, *icons(page)[0]["at"])
        browser.click_at(page, *says(page, "Pass phrase")["buttons"][0])
        says(page, "Saved in Obscura")
        assert browser.run(page, "return document.querySelector('[name=pw]').value") == "made-up-password"
        used = next(m for m in app() if m["offer"] == "use")
        assert used == {"offer": "use", "site": here, "id": None, "password": "made-up-password", "username": "new@example.com"}, used

        print("  not where one is saved, nor in another site's frame", flush=True)
        browser.goto(page, here + "/signup")
        settle(page)
        assert icons(page) == [], icons(page)
        app(saved=False)
        browser.goto(page, here + "/frames")
        settle(page)
        assert {m["site"] for m in app()} == {here}, app()

        print("  locked again behind the page's back", flush=True)
        browser.goto(page, here + "/signup")
        found = until("the icon", lambda: icons(page))
        app(locked=True)
        settle(page)  # coming back to the page is enough for it to notice
        browser.click_at(page, *found[0]["at"])
        says(page, "Unlock Obscura")
        print("passed: Safari's part")
    finally:
        browser.quit()
        site.shutdown()
        shutil.rmtree(built)


if __name__ == "__main__":
    main()
