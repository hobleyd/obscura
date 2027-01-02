#!/usr/bin/env python3
"""The extension in a real browser, with a real server and a website.

    scripts/build-extension.sh && scripts/build-web.sh && cargo build -p obscura-server
    extension/tests/flow.py firefox|chrome|edge

FIREFOX, CHROME and EDGE name the browsers to run, if not those
installed. Needs python3-cryptography, to check passkeys as a website would. With
SHOTS=<folder>, saves pictures of the popup. ONLY=passwords does just the icon that
offers new ones.
"""

import base64, hashlib, hmac, http.server, json, os, pathlib, secrets, struct, subprocess, sys, tempfile, threading, time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import drivers
from drivers import ROOT, free_port, until

PASSWORD = "lantern gravel mosaic otter"
NEXT = "velvet quarry thimble oak"
LEAKED = "correct horse battery staple"  # strong, but famous
SEED = "JBSWY3DPEHPK3PXP"

LOGIN = "<form onsubmit='return false'><input name=search><input name=email type=email><input name=pw type=password><button>Go</button></form>"
PAGES = {
    "/login": LOGIN,
    "/code": "<input name=otp autocomplete=one-time-code>",
    "/together": "<form><input placeholder=Username><input type=password placeholder=Password><input autocomplete=one-time-code inputmode=numeric placeholder='123 456'><input autocomplete=one-time-code style='opacity:0'></form>",
    "/signup": "<input name=email type=email><input type=password autocomplete=new-password name=pw>",
    "/join": "<body style='background:#fff'><form onsubmit='return false'><p><input name=email type=email><p style='position:relative;width:300px'><input name=pw type=password autocomplete=new-password style='width:300px;height:36px;box-sizing:border-box'><button type=button id=eye style='position:absolute;right:4px;top:4px;height:28px;width:40px'>see</button><p><input name=again type=password style='width:300px'><p><input name=pin type=password maxlength=4><input name=current-password type=password></form>",
    "/short": "<input name=pw type=password maxlength=12 style='width:300px'><dialog style='transform:scale(1)'><input name=inside type=password style='width:300px'></dialog>",
    "/hidden": "<form><input name=email type=email><input name=pw type=password style='opacity:0'></form>",
    "/frames": LOGIN + "<iframe width=400 height=200 src='http://127.0.0.1:%d/login'></iframe><iframe sandbox srcdoc='<input type=password>'></iframe>",
    "/picture": "<p>here<img src='http://127.0.0.1:%d/private/picture'>",
    "/passkey": "<button id=touch>Touch</button>",
}


class Site(http.server.BaseHTTPRequestHandler):
    given = []
    def do_GET(self):
        if self.path.startswith("/private"):
            return self.private()
        page = PAGES.get(self.path)
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        text = "<!doctype html><title>Test</title>" + (page or "")
        self.wfile.write((text % self.server.server_port if "%d" in text else text).encode())

    def private(self):
        """Asks for a login itself, as calibre does."""
        right = base64.b64encode("me@example.com:hunter2-Ünïcode".encode()).decode()
        given = self.headers.get("Authorization", "").removeprefix("Basic ")
        Site.given.append((self.path, given))
        self.send_response(200 if given == right and "never" not in self.path else 401)
        if given != right or "never" in self.path:
            self.send_header("WWW-Authenticate", 'Basic realm="The library", charset="UTF-8"')
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>Test</title>" + (b"the books" if given == right else b"no entry"))

    def log_message(self, *_):
        pass


class Server:
    """The real one."""

    def __init__(self, folder):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        key = folder / "key"
        key.write_text(secrets.token_hex(32))
        self.env = dict(os.environ, OBSCURA_ORIGIN=self.url, OBSCURA_WEB_DIR=str(ROOT / "target/web"), OBSCURA_KEY_FILE=str(key),
                        OBSCURA_DB=str(folder / "o.db"), OBSCURA_LISTEN=f"127.0.0.1:{self.port}")
        self.log = open(folder / "server.log", "a")
        self.process = None

    def command(self, *args):
        return subprocess.run([ROOT / "target/debug/obscura-server", *args], env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def start(self):
        self.process = subprocess.Popen([ROOT / "target/debug/obscura-server"], env=self.env, stdout=self.log, stderr=self.log)

        def up():
            try:
                self.command("healthcheck")
                return True
            except subprocess.CalledProcessError:
                return False
        until("the server", up)

    def stop(self):
        if self.process:
            self.process.terminate()
            self.process.wait(10)
            self.process = None


def shots_wanted():
    return bool(os.environ.get("SHOTS"))


def totp(at):
    mac = hmac.new(base64.b32decode(SEED), struct.pack(">Q", int(at) // 30), "sha1").digest()
    start = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[start:start + 4])[0] & 0x7FFFFFFF) % 10**6:06}"


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# Helpers put in front of every script run in the popup.
UI = """
  const wait = async (find, what) => {
    for (let i = 0; i < 150; i++) { const v = find(); if (v) return v; await new Promise((r) => setTimeout(r, 100)); }
    throw new Error(`no ${what}; page says: ${document.body.innerText.slice(0, 400)}`);
  };
  const button = (text) => wait(() => [...document.querySelectorAll("button")].find((b) => b.innerText.trim().startsWith(text) && !b.disabled), `button ${text}`);
  const press = async (text) => (await button(text)).click();
  const says = (text) => wait(() => document.body.innerText.includes(text), `text ${text}`);
  const type = (name, value) => { const el = document.querySelector(`[name="${name}"]`); el.value = value; };
  const line = (title) => wait(() => [...document.querySelectorAll(".list li")].find((li) => li.innerText.includes(title)), `line ${title}`);
"""


def flow(browser, server, site):
    here, elsewhere = f"http://localhost:{site}", f"http://127.0.0.1:{site}"
    ui = lambda page, body, *args: browser.run(page, UI + body, *args)
    shots = os.environ.get("SHOTS")

    def shot(page, name):
        if shots:
            browser.shot(page, pathlib.Path(shots) / f"{browser.name}-{name}.png")

    def step(name):
        print(f"  {name}", flush=True)

    step("make an account")
    popup = browser.open(browser.base + "popup.html?view=start")
    if shots:
        browser.resize(popup, 440, 680)
    ui(popup, "await says('I have an invitation')")
    shot(popup, "1-welcome")
    fields = """await press("I have an invitation"); await button("Create account");
      type("server", args[0]); type("invite", args[1]); type("password", args[2]); type("again", args[2]); await press("Create account");"""
    for bad, why in [("password1234", "too easy to guess"), (LEAKED, "stolen passwords"), (PASSWORD, "That invitation")]:
        ui(popup, fields + "await says(args[3])", server.url, "wrong", bad, why)
        ui(popup, "await press('‹ Back')")
    kit = ui(popup, fields + "await says('Emergency kit'); return [...document.querySelectorAll('dd .mono')].map((e) => e.innerText);",
             server.url, server.command("invite", "Test"), PASSWORD)
    assert len(kit) == 3 and kit[0] == server.url, kit
    shot(popup, "2-kit")
    ui(popup, "document.querySelector('input[type=checkbox]').click(); await press('Done'); await says('Your vault is empty')")

    step("add a login, with a code")
    ui(popup, """await press("Add"); await button("Generate");
      type("title", "Test site"); type("username", "me@example.com"); type("password", "hunter2-Ünïcode"); type("totp", args[0]);
      document.querySelector('[aria-label="Website"]').value = args[1]; await press("Save"); await says("One-time code, changes in");""", SEED, here)
    shot(popup, "3-item")
    ui(popup, """await press("‹ Back"); await press("Add"); await button("Generate"); type("title", "Imposter"); type("password", "x");
      document.querySelector('[aria-label="Website"]').value = "example.org"; await press("Save"); await button("Edit");""")
    until("the items on the server", lambda: "2 items" in server.command("accounts"))

    values = "const f = (d) => [...d.querySelectorAll('input')].map((i) => i.value); return f(document);"

    def tab_of(page):
        url = browser.run(page, "return location.href")
        browser_tabs = "const ext = globalThis.browser ?? chrome; return (await ext.tabs.query({})).filter((t) => t.url === args[0]).at(-1).id;"
        return browser.run(popup, browser_tabs, url)

    def visit(url):
        page = browser.open(url)
        browser.goto(popup, f"{browser.base}popup.html?tab={tab_of(page)}")
        ui(popup, "await says('Settings')")
        return page

    fill = "(await line('Test site')).querySelector('.fill').click();"

    def badge(page):
        text = "const ext = globalThis.browser ?? chrome; return await ext.action.getBadgeText({ tabId: args[0] });"
        return browser.run(popup, text, tab_of(page))

    if os.environ.get("ONLY") == "signins":
        return sign_ins(browser, ui, popup, here, elsewhere, site, shot, step)
    if os.environ.get("ONLY") == "passwords":
        return new_passwords(browser, ui, popup, here, elsewhere, visit, tab_of, shot, step)

    step("fill it where it belongs")
    page = visit(here + "/login")
    shot(popup, "4-home")
    ui(popup, "await says('For localhost');" + fill + "await says('Filled')")
    until("the toolbar to count its login", lambda: badge(page) == "1")
    assert browser.run(page, values) == ["", "me@example.com", "hunter2-Ünïcode"]
    browser.close(page)

    step("not into another site's frame")
    page = visit(here + "/frames")
    time.sleep(0.5)
    ui(popup, fill + "await says('Filled')")
    assert browser.run(page, values)[2] == "hunter2-Ünïcode"
    framed = """const ext = globalThis.browser ?? chrome;
      const found = await ext.scripting.executeScript({ target: { tabId: args[0], allFrames: true },
        func: () => [location.origin, ...[...document.querySelectorAll("input")].map((i) => i.value)] });
      return found.map((f) => f.result);"""
    frames = dict((origin, rest) for origin, *rest in browser.run(popup, framed, tab_of(page)))
    assert frames[elsewhere] == ["", "", ""], frames
    browser.close(page)

    step("not into a sign-up form's or an invisible password box")
    for path in ["/signup", "/hidden"]:
        page = visit(here + path)
        ui(popup, fill + "await says('Filled')")
        assert browser.run(page, values)[-1] == "", path
        browser.close(page)

    step("fill the code")
    page = visit(here + "/code")
    ui(popup, fill + "await says('Filled')")
    now = time.time()
    assert browser.run(page, values)[0] in (totp(now), totp(now - 30))
    browser.close(page)

    step("say when the login has no code")
    page = visit(here + "/code")
    ui(popup, "(await line('Imposter')).querySelector('.fill').click(); await press('Fill just this once'); await says('this login has none')")
    browser.close(page)

    step("fill a login and its code in one form, but no invisible box")
    page = visit(here + "/together")
    ui(popup, fill + "await says('Filled')")
    now = time.time()
    got = browser.run(page, values)
    assert got[:2] == ["me@example.com", "hunter2-Ünïcode"] and got[2] in (totp(now), totp(now - 30)) and got[3] == "", got
    browser.close(page)

    step("offer to add a site it isn't for")
    page = visit(elsewhere + "/login")
    ui(popup, "await says('Nothing saved for this site')")
    assert badge(page) == "", badge(page)
    ui(popup, fill + "await says(\"isn't saved for the site you're on\"); await says('127.0.0.1')")
    shot(popup, "5-offer")
    assert browser.run(page, values) == ["", "", ""]
    ui(popup, "await press('Fill just this once'); await says('Filled')")
    assert browser.run(page, values)[2] == "hunter2-Ünïcode"
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await says('Nothing saved for this site');" + fill + "await press('Add this site and fill'); await says('Filled')")
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await says('Settings'); await line('Test site'); if (document.body.innerText.includes('Nothing saved')) throw new Error('not added');")
    browser.close(page)

    step("not fill a site other than the one agreed to")
    page = visit(elsewhere + "/hidden")
    ui(popup, "(await line('Imposter')).querySelector('.fill').click(); await says(\"isn't saved for the site you're on\")")
    browser.goto(page, here + "/login")
    for choice in ["Fill just this once", "Add this site and fill"]:
        ui(popup, "await press(args[0]); await says('The page has moved'); document.querySelector('.error[role]').remove()", choice)
    assert browser.run(page, values) == ["", "", ""]
    browser.close(page)

    step("tell a web page's scripts nothing")
    page = visit(here + "/login")
    spy = """const ext = globalThis.browser ?? chrome;
      const [{ result }] = await ext.scripting.executeScript({ target: { tabId: args[0] }, func: async () => {
        const ext = globalThis.browser ?? chrome; const seen = [];
        for (const command of ["state", "list", "kit"]) seen.push(await Promise.race([
          ext.runtime.sendMessage({ command }).then((v) => v ?? "nothing", () => "nothing"), new Promise((r) => setTimeout(r, 500, "nothing"))]));
        for (const area of ["session", "local"]) try { seen.push(await ext.storage[area].get() ?? "nothing"); } catch { seen.push("nothing"); }
        return seen; } });
      return result;"""
    told = browser.run(popup, spy, tab_of(page))
    # Firefox can't close storage.local to content scripts; pages never see it.
    assert told[:4] == ["nothing"] * 4 and (told[4] == "nothing" or browser.name == "firefox"), told
    browser.close(page)

    passkeys(browser, ui, popup, here, shot, step)
    sign_ins(browser, ui, popup, here, elsewhere, site, shot, step)
    new_passwords(browser, ui, popup, here, elsewhere, visit, tab_of, shot, step)

    step("carry on after being unloaded")
    browser.unload_background()
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await line('Test site')")

    step("lock when time has passed, even if no timer ran")
    late = """const ext = globalThis.browser ?? chrome; const { times } = await ext.storage.session.get("times");
      await ext.storage.session.set({ times: { ...times, used: times.used - 16 * 60 } });
      const reply = await ext.runtime.sendMessage({ command: "list", search: "" });
      return [reply, Object.keys(await ext.storage.session.get(["session", "times"]))];"""
    assert browser.run(popup, late) == [{"error": "locked"}, []]
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await button('Unlock'); type('password', args[0]); await press('Unlock'); await line('Test site')", PASSWORD)

    step("work offline, then catch up")
    server.stop()
    ui(popup, """await press("Add"); await button("Generate"); type("title", "Made offline"); await press("Save"); await button("Edit");
      await press("‹ Back"); await says("The server can't be reached"); await line("Made offline");""")
    shot(popup, "6-offline")
    browser.unload_background()
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await line('Made offline'); await press('Lock'); await button('Unlock')")
    title = "const ext = globalThis.browser ?? chrome; return await ext.action.getTitle({});"
    until("the padlock", lambda: browser.run(popup, title) == "Obscura: locked")
    shot(popup, "7-locked")
    disk = browser.run(popup, "const ext = globalThis.browser ?? chrome; return JSON.stringify([await ext.storage.local.get(), await ext.storage.session.get()])")
    for secret in ["hunter2", "Made offline", "Test site", "example.com", SEED, PASSWORD]:
        assert secret not in disk, secret
    eye = """type("password", "wrong password"); const box = document.querySelector("[name=password]"); const seen = [box.type];
      for (const name of ["Show password", "Hide password"]) { document.querySelector(`[aria-label="${name}"]`).click(); seen.push(box.type, box.value); }
      return [...seen, document.activeElement === box];"""
    assert ui(popup, eye) == ["password", "text", "wrong password", "password", "wrong password", True]
    if shots:
        ui(popup, "document.querySelector('.eye').click()")
        shot(popup, "7-shown")
    ui(popup, "await press('Unlock'); await says('Wrong password')")
    ui(popup, "type('password', args[0]); await press('Unlock'); await says(\"The server can't be reached\"); await line('Made offline');", PASSWORD)
    server.start()
    ui(popup, "await press('Try now'); await wait(() => !document.querySelector('.banner'), 'end to the warning')")
    until("the offline item on the server", lambda: "5 items" in server.command("accounts"))  # one is the settings
    until("the padlock to go", lambda: browser.run(popup, title) == "Obscura")

    step("import from Bitwarden")
    export = {"encrypted": False, "items": [{"type": 1, "name": "Imported", "login": {"username": "u", "password": "p", "uris": [{"uri": "https://example.org"}]}}]}
    browser.goto(popup, browser.base + "popup.html?view=import")
    ui(popup, """await button("Read the file"); const data = new DataTransfer(); data.items.add(new File([args[0]], "b.json"));
      document.querySelector("[type=file]").files = data.files; await press("Read the file"); await says("1 items"); await press("Import");
      await says("Imported 1"); await press("Done"); await line("Imported");""", json.dumps(export))

    step("import a 2FAS code into a login picked for it")
    codes = {"schemaVersion": 4, "services": [{"name": "Elsewhere", "secret": "JBSWY3DPEHPK3PXP", "otp": {"account": "x"}}]}
    browser.goto(popup, browser.base + "popup.html?view=import")
    ui(popup, """await button("Read the file"); const data = new DataTransfer(); data.items.add(new File([args[0]], "c.2fas"));
      document.querySelector("[type=file]").files = data.files; await press("Read the file"); await says("0 matched");
      (await line("Elsewhere")).querySelector("button").click(); await says("Where Elsewhere x goes");
      const search = document.querySelector("[type=search]"); search.value = "Imported"; search.dispatchEvent(new Event("input"));
      (await line("Imported")).querySelector("button").click(); await says("Put in Imported"); await press("Import");
      await says("Imported 1"); await press("Done"); await line("Imported");
      if (document.body.innerText.includes("Elsewhere")) throw new Error("the code became an item of its own");
      (await line("Imported")).querySelector("button").click(); await says("One-time code, changes in");
      await press("‹ Back"); await line("Imported");""", json.dumps(codes))

    step("put things in folders")
    ui(popup, """await press("Organise"); const tick = async (name) => (await wait(() => [...document.querySelectorAll("label.check")].find((l) => l.innerText.startsWith(name)), name)).querySelector("input").click();
      const pick = document.querySelector('[aria-label="Folder"]'); const choose = (text) => { const p = document.querySelector('[aria-label="Folder"]'); p.value = [...p.options].find((o) => o.text === text).value; p.onchange(); };
      await tick("Imposter"); await tick("Imported"); choose("Shopping"); await press("Move"); await says("Moved 2");
      await tick("Test site"); choose("New folder…"); await press("Move"); await says("Give the new folder a name");
      document.querySelector('[aria-label^="New folder"]').value = "Work"; await press("Move"); await says("Moved 1");""")
    shot(popup, "13-organise")
    ui(popup, """await press("‹ Back"); const box = await wait(() => [...document.querySelectorAll("details")].find((d) => d.innerText.startsWith("Shopping 2")), "Shopping");
      if (box.open) throw new Error("open already"); box.querySelector("summary").click(); (await line("Imposter")).querySelector(".open").click();
      await says("Shopping"); await press("Edit"); await button("Save"); type("notes", "n"); await press("Save"); await button("Edit"); await says("Shopping"); await press("‹ Back");
      await wait(() => [...document.querySelectorAll("details")].find((d) => d.innerText.startsWith("Shopping 2") && d.open), "it still open");""")
    shot(popup, "14-folders")
    ui(popup, """await press("Organise"); (await wait(() => [...document.querySelectorAll(".group")].find((g) => g.innerText.includes("Shopping")), "its heading")).querySelector("button").click();
      await button("Remove this folder"); type("to", "Shops"); await press("Rename"); await says("Shops"); await press("‹ Back"); await says("Shops 2");
      const search = document.querySelector("[type=search]"); search.value = "shops"; search.oninput(); await wait(() => !document.querySelector("details") && document.querySelectorAll(".list li").length === 2, "both found by folder");""")

    step("rename a folder from its title")
    ui(popup, """const search = document.querySelector("[type=search]"); search.value = ""; search.oninput();
      const folder = (name) => wait(() => [...document.querySelectorAll("details")].find((d) => d.innerText.startsWith(name)), name);
      const pen = async (name) => (await wait(() => document.querySelector(`summary [aria-label="Rename ${name}"]`), `pencil for ${name}`)).click();
      const was = (await folder("Work 1")).open;
      await pen("Work"); await button("Remove this folder"); await press("‹ Back");
      if ((await folder("Work 1")).open !== was) throw new Error("the pencil opened or closed it");
      if (!was) (await folder("Work 1")).querySelector("summary").click();
      await wait(() => document.querySelector("details[open] [aria-label='Rename Work']"), "it open"); await new Promise((r) => setTimeout(r, 200));
      await pen("Work"); await button("Remove this folder"); type("to", "  The  office "); await press("Rename");
      if (!(await folder("The office 1")).open) throw new Error("it closed");
      if (document.querySelector("[aria-label='Rename No folder']")) throw new Error("no folder isn't one");""")
    shot(popup, "15-renamed")
    ui(popup, """document.querySelector("summary [aria-label='Rename The office']").click(); await button("Remove this folder"); type("to", "Work"); await press("Rename"); await says("Work 1");""")

    step("delete items")
    ui(popup, """const search = document.querySelector("[type=search]"); search.value = ""; search.oninput();
      const make = async (name) => { await press("Add"); await button("Generate"); type("title", name); await press("Save"); await button("Edit"); };
      await make("Junk one"); await press("Delete"); await says("This can't be undone"); await press("Keep it"); await button("Edit");
      await press("Delete"); await says("This can't be undone"); await press("Delete"); await says("Shops 2");
      if (document.body.innerText.includes("Junk one")) throw new Error("still there");
      await make("Junk two"); await press("‹ Back"); await line("Junk two"); await make("Junk three"); await press("‹ Back"); await press("Organise");
      for (const name of ["Junk two", "Junk three"]) (await wait(() => [...document.querySelectorAll("label.check")].find((l) => l.innerText.startsWith(name)), name)).querySelector("input").click();
      await press("Delete"); await says("these 2: Junk"); await press("Delete"); await says("Tick items"); await wait(() => !document.body.innerText.includes("Junk"), "end to the junk");
      await press("‹ Back"); await says("Shops 2");""")
    shot(popup, "15-deleted")

    step("keep its place while organising")
    ui(popup, """const ext = globalThis.browser ?? chrome;
      const ask = async (command, args) => { const { value, error } = await ext.runtime.sendMessage({ command, ...args }); if (error) throw new Error(error); return value; };
      const ids = [];
      for (let i = 10; i < 50; i++) ids.push(await ask("save", { item: { title: `Row ${i}`, username: "", password: "", notes: "", associations: [], totp: [], passkeys: [] } }));
      await press("Organise");
      const find = (name) => [...document.querySelectorAll("label.check")].find((l) => l.innerText.startsWith(name));
      const row = (name) => wait(() => find(name), name);
      const top = async (name) => (await row(name)).getBoundingClientRect().top;
      const same = (a, b, what) => { if (Math.abs(a - b) > 2) throw new Error(`${what}: ${a} became ${b}`); };
      const shops = () => { const p = document.querySelector('[aria-label="Folder"]'); p.value = [...p.options].find((o) => o.text === "Shops").value; p.onchange(); };
      (await row("Row 30")).scrollIntoView({ block: "center" });
      const [above, place] = [await top("Row 29"), await top("Row 30")];
      (await row("Row 30")).querySelector("input").click(); shops(); await press("Move"); await says("Moved 1");
      same(above, await top("Row 29"), "the row above"); same(place, await top("Row 31"), "the next row");
      if (document.activeElement !== find("Row 31").querySelector("input")) throw new Error("the next isn't ready to tick");

      // Thinking better of deleting, then doing it.
      find("Row 31").querySelector("input").click(); await press("Delete"); await says("This can't be undone"); await press("Keep it"); await row("Row 31");
      same(place, await top("Row 31"), "after keeping it");
      if (!find("Row 31").querySelector("input").checked) throw new Error("its tick went");
      await press("Delete"); await says("This can't be undone"); await press("Delete"); await row("Row 32");
      same(place, await top("Row 32"), "after deleting");

      const search = document.querySelector("[type=search]"); search.value = "row 4"; search.oninput();
      document.querySelector(".toast")?.remove(); find("Row 40").querySelector("input").click(); shops(); await press("Move"); await says("Moved 1");
      if (document.querySelector("[type=search]").value !== "row 4" || !find("Row 20").hidden || find("Row 41").hidden) throw new Error("the search went");
      await ask("delete", { ids: ids.filter((_, i) => i !== 21) });
      await press("‹ Back"); await says("Shops 2");""")

    step("remove it, and add it back with the kit")
    ui(popup, "await press('Settings'); await press('Remove from this browser'); await says('Your account and other devices'); type('password', args[0]); await press('Remove');", PASSWORD)
    left = "const ext = globalThis.browser ?? chrome; return JSON.stringify([(await ext.storage.local.get()).profile ?? null, (await ext.storage.session.get()).session ?? null])"
    until("it to go", lambda: browser.run(popup, left) == "[null,null]")
    browser.goto(popup, browser.base + "popup.html?view=start")
    ui(popup, """await press("I already use Obscura"); await button("Add this browser");
      type("server", args[0]); type("account", args[1]); type("secret", args[2]); type("password", args[3]);
      await press("Add this browser"); await line("Made offline"); await says("Shops 2");
      if (document.body.innerText.includes("Obscura settings")) throw new Error("the settings are listed");
      await press("Settings"); await wait(() => [...document.querySelectorAll("input")].some((i) => i.value === "24"), "the settings from before");
      await press("Devices signed in"); await says("(this one)"); await button("Shut out");""", *kit, PASSWORD)
    shot(popup, "8-devices")

    new_keys(browser, ui, popup, server, kit, shot, step)


def new_passwords(browser, ui, popup, here, elsewhere, visit, tab_of, shot, step):
    """The icon in a page's password boxes."""
    ask = """const ext = globalThis.browser ?? chrome;
      const ask = async (command, args) => { const { value, error } = await ext.runtime.sendMessage({ command, ...args }); if (error) throw new Error(error); return value; };"""
    # Nothing in the page can see these: only an extension can look inside.
    inside = """const ext = globalThis.browser ?? chrome;
      const [{ result }] = await ext.scripting.executeScript({ target: { tabId: args[0] }, func: () => {
        const middle = (el) => { const b = el.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2, b.width]; };
        return [...document.querySelectorAll("div")].map((host) => [host, globalThis.chrome?.dom?.openOrClosedShadowRoot?.(host) ?? host.openOrClosedShadowRoot]).filter(([, root]) => root)
          .map(([host, root]) => ({ at: middle(host), hidden: getComputedStyle(host).display === "none", text: root.querySelector("[role=dialog]")?.innerText ?? "",
            buttons: [...root.querySelectorAll("[role=dialog] button")].map((b) => ({ text: b.innerText, at: middle(b) })) }));
      } });
      return result;"""
    icons = lambda page: browser.run(popup, inside, tab_of(page))
    boxes = """return [...document.querySelectorAll("input")].map((i) => { const b = i.getBoundingClientRect(); return [b.left, b.top, b.right, b.bottom]; })"""
    values = "return Object.fromEntries([...document.querySelectorAll('input')].map((i) => [i.name, i.value]))"

    def one(page, count=1):
        return until("the icons", lambda: (found := icons(page)) and len(found) == count and found)

    def press(page, at):
        browser.click_at(page, at[0], at[1])

    def card(page, says):
        return until(says, lambda: next((i for i in icons(page) if says in i["text"]), None))

    def pick(found, name):
        button = next(b for b in found["buttons"] if b["text"].startswith(name))
        return button["at"], button["text"].split("\n")[-1]

    step("how new passwords are made")
    browser.goto(popup, browser.base + "popup.html?tab=0")
    shown = ui(popup, """await press("Settings"); await says("New pass phrases"); const box = (label) => [...document.querySelectorAll("label")].find((l) => l.innerText.startsWith(label)).querySelector("input, select");
      const set = async (label, value) => { const el = box(label); el.value = value; document.querySelector(".toast")?.remove(); el.dispatchEvent(new Event("change", { bubbles: true })); await says("Saved"); };
      const was = ["Characters", "Special", "Words", "Between"].map((l) => box(l).value);
      await set("Characters", "24"); await set("Special", "a!! -"); await set("Words", "99"); await set("Between", " ");
      return [was, ["Characters", "Special", "Words", "Between"].map((l) => box(l).value), ...[...document.querySelectorAll(".example")].map((e) => e.textContent)];""")
    assert shown[:2] == [["20", "!#$%&*+-=?@^_", "5", "-"], ["24", "!-", "12", " "]], shown
    assert len(shown[2]) == 24 and set(c for c in shown[2] if not c.isalnum()) <= {"!", "-"} and len(shown[3].split(" ")) == 12, shown
    shot(popup, "16-recipe")
    made = ui(popup, ask + """await press("‹ Back"); await press("Settings"); await says("New pass phrases"); await wait(() => [...document.querySelectorAll("input")].some((i) => i.value === "24"), "what was saved");
      if ((await ask("state")).settings.lockAfter !== 15) throw new Error("the lock's time changed");
      await ask("recipe", { recipe: { length: 24, symbols: "!-", words: 4, separator: "." } });
      await press("‹ Back"); await press("Add"); const box = await wait(() => document.querySelector("[name=password]"), "password");
      const next = async (name) => { const was = box.value; await press(name); await wait(() => box.value !== was, "a new one"); return box.value; };
      return [await next("Generate a password"), await next("Generate a pass phrase")];""")
    assert len(made[0]) == 24 and len(made[1].split(".")) == 4, made

    step("no new password where a login is saved, or the vault is locked")
    page = visit(here + "/join")
    time.sleep(1.5)
    assert icons(page) == [], icons(page)
    browser.close(page)
    # Its login covers localhost and was added to 127.0.0.1, so put those aside.
    ui(popup, ask + """for (const row of (await ask("list", { search: "" })).rows) { const item = await ask("get", { id: row.id });
      await ask("save", { id: row.id, item: { ...item, notes: JSON.stringify(item.associations), associations: [] } }); }""")
    page = visit(here + "/join")
    one(page, 3)
    ui(popup, "await press('Lock'); await button('Unlock')")
    browser.run(page, "await new Promise((r) => setTimeout(r, 300))")  # brings it to the front
    until("the icons to go", lambda: icons(page) == [])
    shot(popup, "16-locked")
    ui(popup, "type('password', args[0]); await press('Unlock'); await says('Settings')", PASSWORD)
    browser.run(page, "await new Promise((r) => setTimeout(r, 300))")

    step("offer one in a sign-up form, clear of the site's own button")
    found = one(page, 3)
    rects = browser.run(page, boxes)
    for icon, rect in zip(found, [rects[1], rects[2], rects[4]]):
        assert not icon["hidden"] and rect[1] < icon["at"][1] < rect[3] and rect[0] < icon["at"][0] < rect[2], (icon, rect)
    assert found[0]["at"][0] + 11 <= rects[1][2] - 44 and found[1]["at"][0] > rects[2][2] - 20, (found, rects)
    shot(page, "17-icon")
    # The page can find the element, but not press it.
    browser.run(page, "for (const d of document.querySelectorAll('div')) { if (d.shadowRoot) throw new Error('open'); d.click(); } await new Promise((r) => setTimeout(r, 400))")
    assert not any(i["text"] for i in icons(page))
    press(page, found[0]["at"])
    offer = card(page, "Pass phrase")
    shot(page, "18-offer")
    word, text = pick(offer, "Password")[1], pick(offer, "Pass phrase")[1]
    assert len(word) == 24 and len(text.split(".")) == 4, offer
    press(page, pick(offer, "Make others")[0])
    offer = until("others", lambda: next((i for i in icons(page) if i["text"] and text not in i["text"]), None))

    step("type it in both boxes and save it, with a username typed later")
    at, text = pick(offer, "Pass phrase")
    press(page, at)
    card(page, "Saved in Obscura")
    shot(page, "19-saved")
    assert browser.run(page, values) == {"email": "", "pw": text, "again": text, "pin": "", "current-password": ""}
    lookup = ask + "const { rows } = await ask('list', { search: 'localhost' }); return await Promise.all(rows.map(({ id }) => ask('get', { id })));"
    item = browser.run(popup, lookup)
    assert len(item) == 1 and (item[0]["title"], item[0]["password"], item[0].get("username", "")) == ("localhost", text, ""), item
    browser.click(page, "[name=email]")
    type_keys(browser, page, "new@example.com")
    browser.click(page, "[name=again]")
    until("the username", lambda: browser.run(popup, lookup)[0].get("username") == "new@example.com")

    step("change its mind, without making another")
    until("the card to go", lambda: not any(i["text"] for i in icons(page)))
    press(page, icons(page)[0]["at"])
    at, word = pick(card(page, "Password"), "Password")
    press(page, at)
    until("the other", lambda: browser.run(page, values)["again"] == word)
    item = browser.run(popup, lookup)
    assert len(item) == 1 and (item[0]["password"], item[0]["username"]) == (word, "new@example.com") and item[0]["password_history"][0]["password"] == text, item
    browser.close(page)
    page = visit(here + "/join")
    time.sleep(1.5)
    assert icons(page) == [], "offered where there's now a login"

    step("a page can't ask for more, even from the extension's side")
    spy = """const ext = globalThis.browser ?? chrome;
      const [{ result }] = await ext.scripting.executeScript({ target: { tabId: args[0] }, args: [args[1]], func: async (id) => {
        const ext = globalThis.browser ?? chrome; const said = [];
        for (const m of [{ offer: "use", password: "x".repeat(20) }, { offer: "use", password: "x".repeat(20), id }, { offer: "named", id }, { offer: "toString" }, { offer: "ask", command: "list" }])
          said.push(await Promise.race([ext.runtime.sendMessage(m).then((v) => v ?? "nothing", () => "nothing"), new Promise((r) => setTimeout(r, 800, "nothing"))]));
        return said; } });
      return result;"""
    other = browser.run(popup, ask + "return (await ask('list', { search: 'Imposter' })).rows[0].id")
    told = browser.run(popup, spy, tab_of(page), other)
    refused = {"error": "there's a login for this site already"}
    assert told == [refused, refused, {"value": None}, "nothing", {"value": {"offer": False}}], told
    browser.close(page)

    step("no longer than the site takes, and in a dialog")
    page = visit(elsewhere + "/short")
    found = one(page)
    press(page, found[0]["at"])
    offer = card(page, "Password")
    assert len(pick(offer, "Password")[1]) == 12 and "Pass phrase" not in offer["text"], offer
    browser.run(page, "document.querySelector('dialog').showModal()")
    until("the one in the dialog", lambda: len(icons(page)) == 2)
    rect = browser.run(page, boxes)[1]
    inner = until("it in place", lambda: next((i for i in icons(page) if rect[0] < i["at"][0] < rect[2] and rect[1] < i["at"][1] < rect[3]), None))
    press(page, inner["at"])
    at, text = pick(card(page, "Pass phrase"), "Pass phrase")
    shot(page, "20-dialog")
    press(page, at)
    until("it typed", lambda: browser.run(page, values)["inside"] == text)
    browser.close(page)

    # As they were.
    ui(popup, ask + """const gone = [];
      for (const row of (await ask("list", { search: "" })).rows) { const item = await ask("get", { id: row.id });
        if (["localhost", "127.0.0.1"].includes(item.title)) gone.push(row.id);
        else await ask("save", { id: row.id, item: { ...item, associations: JSON.parse(item.notes), notes: "" } }); }
      if (gone.length !== 2) throw new Error(`made ${gone.length}`);
      await ask("delete", { ids: gone });""")


def type_keys(browser, page, text):
    """As a person would: a script's changes aren't trusted."""
    if browser.name == "firefox":
        element = browser.send("WebDriver:GetActiveElement")
        browser.send("WebDriver:ElementSendKeys", {"id": next(iter(element.values())), "text": text})
    else:
        browser.send("Input.insertText", {"text": text}, browser._session(page))


def new_keys(browser, ui, popup, server, kit, shot, step):
    """The web app stands in for another device."""
    def again(page):
        browser.goto(page, browser.run(page, "return location.href"))

    step("say when another device signs in")
    other = browser.open(server.url + "/")
    ui(other, """await press("I already use Obscura"); await button("Sign in"); type("account", args[0]); type("secret", args[1]); type("password", args[2]);
      document.querySelector("[name=remember]").click(); await press("Sign in"); await line("Made offline");""", kit[1], kit[2], PASSWORD)
    ui(other, """await press("Settings"); const length = await wait(() => [...document.querySelectorAll("input")].find((i) => i.value === "24"), "the other's settings");
      length.value = "26"; length.dispatchEvent(new Event("change", { bubbles: true })); await says("Saved"); await press("‹ Back"); await line("Made offline");""")
    until("the settings here too", lambda: browser.run(popup, """const ext = globalThis.browser ?? chrome; await ext.runtime.sendMessage({ command: "sync" });
      return (await ext.runtime.sendMessage({ command: "state" })).value.settings.recipe.length === 26;"""))
    sync = "const ext = globalThis.browser ?? chrome; await ext.runtime.sendMessage({ command: 'sync' });"
    browser.run(popup, sync)
    again(popup)
    ui(popup, "await says('signed in to your account on')")
    shot(popup, "9-new-device")

    step("shut it out, with a new kit")
    ui(popup, """await press("No, shut it out"); await button("Shut it out"); type("password", args[0]); await press("Shut it out"); await says("Your new emergency kit");""", PASSWORD)
    shot(popup, "10-new-kit")
    new = ui(popup, """const found = [...document.querySelectorAll("dd .mono")].map((e) => e.innerText);
      document.querySelector("input[type=checkbox]").click(); await press("Use the new keys"); await says("Everything has new keys"); await press("Done"); await line("Made offline"); return found;""")
    assert new[:2] == kit[:2] and new[2] != kit[2]
    # Unlocked, with the old keys, and an unsent change.
    ui(other, """await press("Add"); await button("Generate"); type("title", "From the other"); await press("Save"); await button("Edit"); await press("‹ Back"); await says("so this one has stopped syncing");""")
    shot(other, "11-stopped")
    ui(other, """await press("Continue"); await button("Sign in"); type("password", args[0]); await press("Sign in"); await says("Wrong password");
      type("password", args[0]); type("secret", args[1]); await press("Sign in"); await line("From the other"); await line("Made offline");""", PASSWORD, new[2])
    browser.run(popup, sync)
    again(popup)
    ui(popup, "await line('From the other'); await says('Was that you?'); await press('Yes'); await wait(() => !document.querySelector('.banner'), 'end to the question')")

    step("change the master password")
    browser.goto(popup, browser.base + "popup.html?view=password")
    change = """await button("Change it"); type("password", args[0]); type("next", args[1]); type("again", args[1]); await press("Change it"); await says(args[2]);"""
    ui(popup, change, "wrong", NEXT, "Wrong password")
    ui(popup, change, PASSWORD, "password1234", "too easy to guess")
    ui(popup, change, PASSWORD, LEAKED, "stolen passwords")
    shot(popup, "12-password")
    ui(popup, change + "await press('Done'); await line('From the other')", PASSWORD, NEXT, "Everything has new keys")

    step("take the new one on the other device")
    again(other)
    ui(other, "await button('Unlock'); type('password', args[0]); await press('Unlock'); await line('From the other');", NEXT)
    again(other)
    ui(other, "await button('Unlock'); type('password', args[0]); await press('Unlock'); await says('Wrong password');", PASSWORD)
    browser.close(other)


def passkeys(browser, ui, popup, here, shot, step):
    page = browser.open(here + "/passkey")
    script = """
      const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
      const un = (t) => Uint8Array.from(atob(t.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
      window.outcome = null;
      const [kind, challenge, id, verification] = args;
      const publicKey = kind === "create"
        ? { rp: { name: "Test RP" }, user: { id: un("dXNlcg"), name: "me@example.com", displayName: "Me" }, challenge: un(challenge),
            pubKeyCredParams: [{ type: "public-key", alg: -7 }], excludeCredentials: id ? [{ type: "public-key", id: un(id) }] : [],
            authenticatorSelection: { userVerification: verification }, extensions: { credProps: true } }
        : { challenge: un(challenge), allowCredentials: id ? [{ type: "public-key", id: un(id) }] : [], userVerification: verification };
      navigator.credentials[kind]({ publicKey }).then((c) => {
        const r = c.response;
        window.outcome = { id: c.id, raw: b64(c.rawId), client: b64(r.clientDataJSON), json: c.toJSON(), right: c instanceof PublicKeyCredential,
          ...(kind === "create"
            ? { data: b64(r.getAuthenticatorData()), key: b64(r.getPublicKey()), right: c instanceof PublicKeyCredential && r instanceof AuthenticatorAttestationResponse, rk: c.getClientExtensionResults().credProps.rk }
            : { data: b64(r.authenticatorData), signature: b64(r.signature), user: b64(r.userHandle) }) };
      }, (e) => (window.outcome = { error: e.name }));"""

    def ask(kind, answer, *args, credential="", verification="preferred"):
        challenge = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        before = set(browser.pages())
        browser.run(page, script, kind, challenge, credential, verification)
        prompt = until("the prompt", lambda: set(browser.pages()) - before).pop()
        until("the prompt's page", lambda: "prompt.html" in browser.run(prompt, "return location.href"))
        ui(prompt, "await says('localhost')")
        if shots_wanted():
            browser.resize(prompt, 420, 560)
        shot(prompt, f"passkey-{kind}-{verification}")
        try:
            ui(prompt, answer, *args)
        except drivers.Gone:
            pass  # it closes as soon as it's answered
        outcome = until("an answer", lambda: browser.run(page, "return window.outcome"))
        until("the prompt to close", lambda: prompt not in browser.pages())
        if "client" in outcome:
            client = json.loads(unb64(outcome["client"]))
            assert client == {"type": f"webauthn.{kind}", "challenge": challenge, "origin": here, "crossOrigin": False}, client
            data = unb64(outcome["data"])
            assert data[:32] == hashlib.sha256(b"localhost").digest()
            assert outcome["raw"] == outcome["id"] == outcome["json"]["rawId"] and outcome["right"]
            outcome["verified"] = bool(data[32] & 4)
        return outcome

    step("say that passkeys are available")
    assert browser.run(page, "return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()")
    browser.click(page, "#touch")

    step("save a passkey")
    assert ask("create", "await press('Cancel')") == {"error": "NotAllowedError"}
    made = ask("create", "await press('Save as a new item')")
    assert made["rk"]
    key = serialization.load_der_public_key(unb64(made["key"]))

    def check(used):
        signed = unb64(used["data"]) + hashlib.sha256(unb64(used["client"])).digest()
        key.verify(unb64(used["signature"]), signed, ec.ECDSA(hashes.SHA256()))
        assert used["id"] == made["id"] and unb64(used["user"]) == b"user"
        try:
            key.verify(unb64(used["signature"]), signed + b"x", ec.ECDSA(hashes.SHA256()))
            raise AssertionError("anything verifies")
        except InvalidSignature:
            pass

    step("sign in with it")
    check(ask("get", "await press('me@example.com')"))
    check(ask("get", "await press('me@example.com')", credential=made["id"]))
    assert ask("create", "await says('already has'); await press('OK')", credential=made["id"]) == {"error": "InvalidStateError"}

    step("keep it when its item is edited")
    ui(popup, """await press("Settings"); await press("‹ Back"); (await line("Test RP")).querySelector(".open").click();
      await press("Edit"); await button("Save"); type("notes", "edited"); await press("Save"); await button("Edit"); await says("edited"); await press("‹ Back");""")
    check(ask("get", "await press('me@example.com')"))

    step("close the prompt when the site gives up")
    before = set(browser.pages())
    browser.run(page, """window.outcome = null; const stop = new AbortController(); window.stop = stop;
      navigator.credentials.get({ signal: stop.signal, publicKey: { challenge: new Uint8Array(32) } }).catch((e) => (window.outcome = e.name));""")
    prompt = until("the prompt", lambda: set(browser.pages()) - before).pop()
    until("the prompt's page", lambda: "prompt.html" in browser.run(prompt, "return location.href"))
    ui(prompt, "await says('localhost')")
    browser.run(page, "window.stop.abort()")
    until("the prompt to close", lambda: prompt not in browser.pages())
    assert browser.run(page, "return window.outcome") == "AbortError"

    step("prove who's there when a site insists")
    browser.run(popup, """const ext = globalThis.browser ?? chrome; const { times } = await ext.storage.session.get("times");
      await ext.storage.session.set({ times: { ...times, verified: 0 } });""")
    used = ask("get", "await press('me@example.com')")
    assert not used["verified"]
    used = ask("get", """await press("me@example.com"); await says("Enter your master password");
      document.querySelector("input").value = "wrong"; await press("me@example.com"); await says("Wrong password");
      document.querySelector("input").value = args[0]; await press("me@example.com");""", PASSWORD, verification="required")
    check(used)
    assert used["verified"]

    step("unlock first if it's locked")
    ui(popup, "await press('Lock'); await button('Unlock')")
    check(ask("get", "type('password', args[0]); await press('Unlock'); await press('me@example.com');", PASSWORD))
    browser.close(page)
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await says('Settings')")


def sign_ins(browser, ui, popup, here, elsewhere, site, shot, step):
    """Servers that ask for a login themselves, where the browser shows its own box."""
    given = lambda path: [g for p, g in Site.given if p == path]
    page = browser.open(here + "/login")
    text = "return document.body.innerText"

    def go(url):
        # Not by the driver, which would wait for the page.
        before = set(browser.pages())
        browser.run(page, "setTimeout(() => (location.href = args[0]), 0)", url)
        return before

    def asked(before):
        prompt = until("the prompt", lambda: set(browser.pages()) - before).pop()
        until("the prompt's page", lambda: "prompt.html" in browser.run(prompt, "return location.href"))
        ui(prompt, "await says('localhost')")
        return prompt

    def press(prompt, body, *args):
        try:
            ui(prompt, body, *args)
        except RuntimeError as e:  # it closes as it's pressed
            if prompt in browser.pages() and "went away" not in str(e):
                raise

    step("offer a login to a server that asks for one itself")
    prompt = asked(go(here + "/private"))
    ui(prompt, "await says('The library'); await button('Test site')")
    shot(prompt, "sign-in")
    assert given("/private") == [""], "sent before it was chosen"
    press(prompt, "await press('Test site')")
    until("the page", lambda: "the books" in browser.run(page, text))
    assert len(given("/private")) == 2

    step("say when it's refused, and not send it again unasked")
    prompt = asked(go(here + "/private/never"))
    press(prompt, "await press('Test site')")
    until("the first to close", lambda: prompt not in browser.pages())
    again = until("the second prompt", lambda: [p for p in browser.pages() if p not in (page, popup) and "prompt.html" in browser.run(p, "return location.href")])[0]
    ui(again, "await says('refused that login')")
    sent = len(given("/private/never"))
    press(again, "await press('Cancel')")
    until("the second to close", lambda: again not in browser.pages())
    time.sleep(1)
    assert len(given("/private/never")) == sent
    browser.run(page, text)  # which the browser's own box would stop

    if browser.name == "firefox":
        step("leave it to the browser's own box")
        prompt = asked(go(here + "/private/typed"))
        press(prompt, "await press('Type it myself')")
        browser.send("WebDriver:SwitchToWindow", {"handle": page})
        until("the browser's box", lambda: browser.send("WebDriver:GetAlertText"))
        browser.send("WebDriver:DismissAlert")
        assert given("/private/typed") == [""]

    step("unlock first if it's locked")
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await press('Lock'); await button('Unlock')")
    prompt = asked(go(here + "/private/locked"))
    press(prompt, "type('password', args[0]); await press('Unlock'); await press('Test site')", PASSWORD)
    until("the page", lambda: "the books" in browser.run(page, "return location.pathname === '/private/locked' && document.body.innerText || ''"))

    step("not for what another site puts in its page")
    before = go(here + "/picture")
    until("the picture to be asked for", lambda: given("/private/picture"))
    time.sleep(1)
    assert set(browser.pages()) == before
    browser.goto(popup, browser.run(popup, "return location.href"))
    ui(popup, "await says('Settings')")


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "firefox"
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as folder:
        server = Server(pathlib.Path(folder))
        server.start()
        browser = None
        try:
            browser = getattr(drivers, which.capitalize())()
            print(f"{which}:")
            flow(browser, server, site.server_port)
            print("all passed")
        finally:
            if browser:
                browser.quit()
            server.stop()


if __name__ == "__main__":
    main()
