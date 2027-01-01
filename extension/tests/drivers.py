"""Just enough of a browser driver for flow.py, using only the standard library."""

import base64, json, os, pathlib, select, shutil, socket, subprocess, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[2]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def until(what, check, seconds=15):
    end = time.monotonic() + seconds
    while True:
        try:
            value = check()
        except RuntimeError:  # the page is still loading, or has gone
            value = None
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.1)


class Gone(RuntimeError):
    """The page closed or moved on while a script was running in it."""


def answer(result):
    if not isinstance(result, dict):
        raise Gone("the page went away")
    if "e" in result:
        raise RuntimeError(result["e"])
    return result.get("v")


class Firefox:
    """Over Marionette. Pages are window handles."""

    name = "firefox"
    ID = "{bc01ae2e-de8d-46c7-8395-8c7f7d214a09}"
    UUID = "5f3b7f0e-52a4-4a0c-9d3c-0b5cf8a7e001"
    base = f"moz-extension://{UUID}/"

    def __init__(self, extension=ROOT / "target/extension/firefox"):
        # Under the checkout, since a snap's Firefox can't see /tmp or dot-folders.
        self.profile = ROOT / "target" / f"test-profile-{os.getpid()}"
        self.profile.mkdir(parents=True)
        port = free_port()
        prefs = {
            "marionette.port": port,
            "extensions.webextensions.uuids": json.dumps({self.ID: self.UUID}),
            "browser.shell.checkDefaultBrowser": False,
            "datareporting.policy.dataSubmissionEnabled": False,
            "app.update.disabledForTesting": True,
            "ui.systemUsesDarkTheme": int(os.environ.get("DARK", "0")),
        }
        lines = [f"user_pref({json.dumps(k)}, {json.dumps(v)});" for k, v in prefs.items()]
        (self.profile / "user.js").write_text("\n".join(lines))
        self.log = open(self.profile / "firefox.log", "w")
        self.process = subprocess.Popen(
            [os.environ.get("FIREFOX", "firefox"), "--headless", "--no-remote", "--marionette",
             "--profile", str(self.profile), "about:blank"],
            stdout=self.log, stderr=self.log, env=dict(os.environ, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS="1"),
        )
        self.socket = until("Firefox", lambda: self._connect(port), 40)
        self.buffer = b""
        self._read()
        self.last = 0
        self.send("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"timeouts": {"script": 30000}}}})
        self.send("Addon:Install", {"path": str(extension), "temporary": True})

    @staticmethod
    def _connect(port):
        try:
            return socket.create_connection(("127.0.0.1", port), 1)
        except OSError:
            return None

    def _read(self):
        self.socket.settimeout(45)
        while b":" not in self.buffer:
            self.buffer += self.socket.recv(65536)
        size, _, rest = self.buffer.partition(b":")
        while len(rest) < int(size):
            rest += self.socket.recv(65536)
        self.buffer = rest[int(size):]
        return json.loads(rest[: int(size)])

    def send(self, command, params=None):
        self.last += 1
        data = json.dumps([0, self.last, command, params or {}]).encode()
        self.socket.sendall(str(len(data)).encode() + b":" + data)
        _, _, error, result = self._read()
        if error:
            if error["error"] in ("no such window", "javascript error") and "discarded" in error["message"] or "unloaded" in error["message"]:
                raise Gone(error["message"])
            raise RuntimeError(f"{command}: {error['error']}: {error['message']}")
        return result["value"] if isinstance(result, dict) and "value" in result else result

    def pages(self):
        return self.send("WebDriver:GetWindowHandles")

    def open(self, url):
        page = self.send("WebDriver:NewWindow", {"type": "tab"})["handle"]
        self.goto(page, url)
        return page

    def goto(self, page, url):
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        if not url.startswith("moz-extension:"):
            self.send("WebDriver:Navigate", {"url": url})
            return
        # Marionette won't go to an extension's page, so the browser itself does.
        self.chrome("""
          const done = arguments[arguments.length - 1];
          const browser = gBrowser.selectedBrowser;
          const listener = { onStateChange(b, progress, request, flags) {
            const { STATE_STOP, STATE_IS_WINDOW } = Ci.nsIWebProgressListener;
            if (b !== browser || !progress.isTopLevel || !(flags & STATE_STOP) || !(flags & STATE_IS_WINDOW)) return;
            if (browser.currentURI.spec !== arguments[0]) return;
            gBrowser.removeTabsProgressListener(listener); done(true); } };
          gBrowser.addTabsProgressListener(listener);
          browser.fixupAndLoadURIString(arguments[0], { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });
        """.replace("arguments[0]", json.dumps(url)))

    def close(self, page):
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        left = self.send("WebDriver:CloseWindow")
        self.send("WebDriver:SwitchToWindow", {"handle": left[0]})

    def run(self, page, body, *args):
        """An async function's body, in the page. `args` is its arguments."""
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        script = """const done = arguments[arguments.length - 1]; const args = [...arguments].slice(0, -1);
          (async () => {%s})().then((v) => done({ v }), (e) => done({ e: `${e.name}: ${e.message}` }));""" % body
        result = self.send("WebDriver:ExecuteAsyncScript", {"script": script, "args": list(args), "sandbox": None})
        return answer(result)

    def click(self, page, selector):
        """As a person would, which is what counts as having touched the page."""
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        element = self.send("WebDriver:FindElement", {"using": "css selector", "value": selector})
        self.send("WebDriver:ElementClick", {"id": next(iter(element.values()))})

    def click_at(self, page, x, y):
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        press = [{"type": "pointerMove", "x": round(x), "y": round(y), "origin": "viewport"}, {"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0}]
        self.send("WebDriver:PerformActions", {"actions": [{"type": "pointer", "id": "mouse", "actions": press}]})

    def shot(self, page, path):
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        pathlib.Path(path).write_bytes(base64.b64decode(self.send("WebDriver:TakeScreenshot", {"full": False})))

    def resize(self, page, width, height):
        self.send("WebDriver:SwitchToWindow", {"handle": page})
        self.send("WebDriver:SetWindowRect", {"width": width, "height": height})

    def unload_background(self):
        """As the browser does to an idle extension."""
        self.chrome("""
          const done = arguments[arguments.length - 1];
          WebExtensionPolicy.getByID(arguments[0]).extension.terminateBackground({ ignoreDevToolsAttached: true })
            .then(() => done(true), (e) => done(String(e)));""", self.ID)

    def chrome(self, script, *args):
        self.send("Marionette:SetContext", {"value": "chrome"})
        try:
            return self.send("WebDriver:ExecuteAsyncScript", {"script": script, "args": list(args)})
        finally:
            self.send("Marionette:SetContext", {"value": "content"})

    def quit(self):
        try:
            self.send("Marionette:Quit", {"flags": ["eForceQuit"]})
        except (OSError, RuntimeError, ValueError):
            pass
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.log.close()
        shutil.rmtree(self.profile, ignore_errors=True)


class Chrome:
    """Over the DevTools protocol, on a pipe: only that may load extensions."""

    name = "chrome"
    program = os.environ.get("CHROME", "google-chrome")

    def __init__(self):
        self.profile = pathlib.Path(tempfile.mkdtemp(prefix="obscura-test-"))
        self.log = open(self.profile / "browser.log", "w")
        theirs_in, self.out = os.pipe()
        self.into, theirs_out = os.pipe()
        # The browser expects to read from 3 and write to 4. A shell puts them there.
        flags = ["--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", "--no-first-run",
                 "--no-default-browser-check", "--disable-gpu", "--password-store=basic", "--disable-sync",
                 f"--user-data-dir={self.profile}/data", "about:blank"]
        if os.environ.get("NO_SANDBOX"):  # where unprivileged user namespaces are off
            flags.insert(0, "--no-sandbox")
        self.process = subprocess.Popen(
            ["bash", "-c", f'exec "$0" "$@" 3<&{theirs_in} 4>&{theirs_out}', self.program, *flags],
            pass_fds=(theirs_in, theirs_out), stdout=self.log, stderr=self.log,
        )
        os.close(theirs_in)
        os.close(theirs_out)
        self.buffer, self.last, self.sessions = b"", 0, {}
        folder = str(ROOT / "target/extension" / self.name)
        self.base = f"chrome-extension://{self.send('Extensions.loadUnpacked', {'path': folder})['id']}/"

    def send(self, method, params=None, session=None, seconds=45):
        self.last += 1
        message = {"id": self.last, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        os.write(self.out, json.dumps(message).encode() + b"\0")
        end = time.monotonic() + seconds
        while True:
            while b"\0" not in self.buffer:
                if not select.select([self.into], [], [], max(0, end - time.monotonic()))[0]:
                    raise AssertionError(f"no answer to {method}")
                data = os.read(self.into, 1 << 20)
                if not data:
                    log = (self.profile / "browser.log").read_text(errors="replace")
                    raise AssertionError(f"the browser stopped ({self.process.poll()}):\n{log[-3000:]}")
                self.buffer += data
            line, _, self.buffer = self.buffer.partition(b"\0")
            got = json.loads(line)
            if got.get("method") == "Target.detachedFromTarget" and got["params"]["sessionId"] == session:
                self.sessions = {k: v for k, v in self.sessions.items() if v != session}
                raise Gone("the page closed")
            if got.get("id") == self.last:
                if "error" in got:
                    text = got["error"]["message"]
                    raise (Gone if "context" in text or "navigated" in text or "session" in text.lower() else RuntimeError)(f"{method}: {text}")
                return got["result"]

    def _session(self, page):
        if page not in self.sessions:
            attached = self.send("Target.attachToTarget", {"targetId": page, "flatten": True})
            self.sessions[page] = attached["sessionId"]
        return self.sessions[page]

    def pages(self):
        return [t["targetId"] for t in self.send("Target.getTargets")["targetInfos"] if t["type"] == "page"]

    def open(self, url):
        page = self.send("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.goto(page, url)
        return page

    def goto(self, page, url):
        session = self._session(page)
        result = self.send("Page.navigate", {"url": url}, session)
        if result.get("errorText"):
            raise AssertionError(f"{url}: {result['errorText']}")
        until(url, lambda: self.run(page, "return document.readyState === 'complete' && location.href !== 'about:blank'"))

    def close(self, page):
        self.send("Target.closeTarget", {"targetId": page})
        self.sessions.pop(page, None)
        until("the page to close", lambda: page not in self.pages())

    def run(self, page, body, *args):
        script = """(async () => { const args = %s; %s })().then((v) => ({ v }), (e) => ({ e: `${e.name}: ${e.message}` }))""" % (json.dumps(args), body)
        result = self.send("Runtime.evaluate", {"expression": script, "awaitPromise": True, "returnByValue": True}, self._session(page))
        if "exceptionDetails" in result:
            raise RuntimeError(json.dumps(result["exceptionDetails"])[:500])
        return answer(result["result"].get("value"))

    def click(self, page, selector):
        x, y = self.run(page, "const b = document.querySelector(args[0]).getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]", selector)
        self.click_at(page, x, y)

    def click_at(self, page, x, y):
        for kind in ["mousePressed", "mouseReleased"]:
            self.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1}, self._session(page))

    def shot(self, page, path):
        self.send("Page.bringToFront", {}, self._session(page))
        data = self.send("Page.captureScreenshot", {}, self._session(page))["data"]
        pathlib.Path(path).write_bytes(base64.b64decode(data))

    def resize(self, page, width, height):
        self.send("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False}, self._session(page))

    def unload_background(self):
        """As the browser does to an idle extension."""
        workers = [t["targetId"] for t in self.send("Target.getTargets")["targetInfos"] if t["type"] == "service_worker" and t["url"].startswith(self.base)]
        assert workers, "the background worker isn't running"
        for worker in workers:
            self.send("Target.closeTarget", {"targetId": worker})
        until("the worker to stop", lambda: not {t["targetId"] for t in self.send("Target.getTargets")["targetInfos"]} & set(workers))

    def quit(self):
        try:
            self.send("Browser.close", seconds=5)
        except (AssertionError, RuntimeError, OSError):
            pass
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        os.close(self.out)
        os.close(self.into)
        self.log.close()
        shutil.rmtree(self.profile, ignore_errors=True)


class Edge(Chrome):
    name = "edge"
    program = os.environ.get("EDGE", "microsoft-edge")
