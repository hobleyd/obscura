#!/usr/bin/env python3
"""The web app in a real browser, from a real server.

    scripts/build-extension.sh && scripts/build-web.sh && cargo build -p obscura-server
    web/test.py firefox|chrome|edge

See extension/tests/flow.py, which this borrows from.
"""

import json, os, pathlib, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "extension/tests"))
os.environ["OBSCURA_WEB_DIR"] = str(ROOT / "target/web")

import drivers
from drivers import until
from flow import PASSWORD, SEED, UI, Server


def flow(browser, server):
    ui = lambda page, body, *args: browser.run(page, UI + body, *args)
    shots = os.environ.get("SHOTS")

    def step(name):
        print(f"  {name}", flush=True)

    def shot(page, name):
        if shots:
            browser.shot(page, pathlib.Path(shots) / f"{browser.name}-web-{name}.png")

    stored = lambda page: browser.run(page, "return localStorage.getItem('obscura')")

    step("make an account at the second try, keeping a copy")
    page = browser.open(server.url + "/")
    ui(page, "await says('only as trustworthy as the server')")
    shot(page, "1-welcome")
    kit = ui(page, """await press("I have an invitation"); await button("Create account");
      type("invite", "wrong"); type("password", args[1]); type("again", args[1]); document.querySelector("[name=remember]").click();
      await press("Create account"); await says("That invitation isn't valid");
      type("invite", args[0]); await press("Create account"); await says("Emergency kit"); return [...document.querySelectorAll("dd .mono")].map((e) => e.innerText);""",
             server.command("invite", "Test"), PASSWORD)
    assert kit[0] == server.url, kit
    ui(page, "document.querySelector('input[type=checkbox]').click(); await press('Done'); await says('Your vault is empty')")
    ui(page, """await press("Add"); await button("Generate"); type("title", "Test site"); type("username", "me@example.com");
      type("password", "hunter2"); type("totp", args[0]); await press("Save"); await says("One-time code, changes in"); await press("‹ Back");""", SEED)
    until("the item on the server", lambda: "1 items" in server.command("accounts"))

    step("run nothing but its own code")
    refused = """try { document.body.insertAdjacentHTML("beforeend", "<b>x</b>"); return "allowed"; } catch (e) { return e.name; }"""
    assert browser.run(page, refused) == "TypeError"
    outside = "try { await fetch(args[0]); return 'allowed'; } catch (e) { return e.name; }"
    assert browser.run(page, outside, server.url.replace("127.0.0.1", "localhost") + "/healthz") == "TypeError"

    step("lock when reloaded, and leave nothing readable")
    browser.goto(page, server.url + "/")
    ui(page, "await button('Unlock')")
    for secret in ["hunter2", "Test site", "example.com", SEED, PASSWORD]:
        assert secret not in stored(page), secret
    ui(page, "type('password', 'wrong'); await press('Unlock'); await says('Wrong password'); type('password', args[0]); await press('Unlock'); await line('Test site')", PASSWORD)
    if shots:
        shot(page, "2-home")

    step("open and work without the server")
    until("the page's own copy", lambda: browser.run(page, "return (await caches.keys()).length === 1 && Boolean(navigator.serviceWorker.controller)"))
    server.stop()
    browser.goto(page, server.url + "/")
    ui(page, """await button("Unlock"); type("password", args[0]); await press("Unlock"); await says("The server can't be reached");
      await press("Add"); await button("Generate"); type("title", "Made offline"); await press("Save"); await button("Edit"); await press("‹ Back"); await says("1 change will be sent");""", PASSWORD)
    shot(page, "3-offline")
    server.start()
    ui(page, "await press('Try now'); await wait(() => !document.querySelector('.banner'), 'end to the warning')")
    until("the offline item on the server", lambda: "2 items" in server.command("accounts"))

    step("only one tab at a time")
    second = browser.open(server.url + "/")
    ui(second, "await button('Unlock')")
    ui(page, "await says('open in another tab')")
    assert "Made offline" not in browser.run(page, "return document.body.innerText")
    browser.close(page)

    step("leave nothing on someone else's computer")
    ui(second, "type('password', args[0]); await press('Unlock'); await press('Settings'); await press('Remove from this browser'); await says('Your account and other'); type('password', args[0]); await press('Remove'); ", PASSWORD)
    until("it to go", lambda: stored(second) is None)
    until("the welcome", lambda: "I already use Obscura" in browser.run(second, "return document.body.innerText"))
    ui(second, """await press("I already use Obscura"); await button("Sign in"); type("account", args[0]); type("secret", args[1]); type("password", args[2]);
      await press("Sign in"); await line("Test site"); await line("Made offline");""", kit[1], kit[2], PASSWORD)
    shot(second, "4-joined")
    assert stored(second) is None
    browser.goto(second, server.url + "/")
    ui(second, "await says('I already use Obscura')")


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "firefox"
    with tempfile.TemporaryDirectory() as folder:
        server = Server(pathlib.Path(folder))
        server.start()
        browser = None
        try:
            browser = getattr(drivers, which.capitalize())()
            print(f"{which}, web app:")
            flow(browser, server)
            print("all passed")
        finally:
            if browser:
                browser.quit()
            server.stop()


main()
