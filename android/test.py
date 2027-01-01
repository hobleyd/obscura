#!/usr/bin/env python3
"""The app in an emulator of its own, with a real server and a website that
checks passkeys.

    OBSCURA_KEYSTORE=... scripts/build-android.sh assembleDebug assembleRelease
    cargo build -p obscura-server
    android/test.py

Needs the Android SDK, hardware virtualisation (/dev/kvm), about 8 GB of disk and
python3-cryptography. IMAGE names another system image. Pictures and logs go to
target/android-test. The emulator is deleted afterwards.
"""

import os, pathlib, re, secrets, shutil, socket, subprocess, sys, tempfile, time
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
SDK = pathlib.Path(os.environ.get("ANDROID_HOME", pathlib.Path.home() / "Android/Sdk"))
# Later ones crash as they start, without a real graphics card.
IMAGE = os.environ.get("IMAGE", "system-images;android-36;google_apis_playstore;x86_64")
GRAPHICS = os.environ.get("GRAPHICS", "-gpu swiftshader_indirect").split()
OUT = ROOT / "target/android-test"
APP = "au.com.sharpblue.obscura.debug"
MASTER = "lantern gravel mosaic otter"
NEXT = "velvet quarry thimble oak"
PIN = "2580"
SERIAL = "emulator-5590"
# By its icon: Android's words for it vary. It keeps itself out of pictures.
PROMPT = re.compile("biometric_icon")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def adb(*args, check=True, binary=False, timeout=60):
    r = subprocess.run([SDK / "platform-tools/adb", "-s", SERIAL, *map(str, args)], capture_output=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"adb {args}: {r.stderr.decode()[:300]}")
    return r.stdout if binary else r.stdout.decode(errors="replace").strip()


def shell(command, **kw):
    return adb("shell", command, **kw)


class Node:
    def __init__(self, x):
        self.text = x.get("text") or ""
        self.says = x.get("content-desc") or ""
        self.id = (x.get("resource-id") or "").split("/")[-1]
        self.hint = x.get("hint") or ""
        self.kind = x.get("class", "").split(".")[-1]
        self.package = x.get("package")
        self.checked = x.get("checked") == "true"
        self.enabled = x.get("enabled") == "true"
        a, b, c, d = map(int, re.findall(r"-?\d+", x.get("bounds")))
        self.box = (a, b, c, d)
        self.at = ((a + c) // 2, (b + d) // 2)

    def __repr__(self):
        return f"{self.kind} {self.id!r} {self.text!r} {self.says!r} {self.box}"


pictures = 0


def picture(name):
    global pictures
    pictures += 1
    (OUT / f"{pictures:02} {name}.png").write_bytes(adb("exec-out", "screencap", "-p", binary=True, check=False))


def screen():
    for _ in range(4):
        said = adb("exec-out", "uiautomator dump --windows /dev/tty", check=False)
        start, end = said.find("<?xml"), said.rfind(">")
        if start >= 0:
            try:
                return [Node(x) for x in ET.fromstring(said[start : end + 1]).iter("node")]
            except ET.ParseError:
                pass
        time.sleep(0.5)
    return []


def find(wanted, nodes=None):
    """By id or words: exact, or a pattern."""
    for n in screen() if nodes is None else nodes:
        for value in (n.text, n.says, n.id, n.hint):
            if value and (wanted.fullmatch(value) if isinstance(wanted, re.Pattern) else value == wanted) and n.box[2] > n.box[0]:
                return n


def wait(wanted, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        if found := find(wanted):
            return found
        time.sleep(0.3)
    raise AssertionError(f"never saw {wanted!r}")


def tap(wanted, seconds=20):
    n = wanted if isinstance(wanted, Node) else wait(wanted, seconds)
    shell(f"input tap {n.at[0]} {n.at[1]}")
    time.sleep(0.4)
    return n


def clear(length):
    """Empties the box being typed in. Ctrl+A is sometimes missed."""
    shell("input keyevent MOVE_END" + " DEL" * (length + 3))


def type_in(wanted, text):
    for _ in range(4):
        tap_below(wanted)
        # `input` breaks at spaces.
        shell("input text '%s'" % text.replace(" ", "%s"))
        time.sleep(0.5)
        # Out of the way of what's below. Until the keyboard is really there, this
        # would leave the page.
        if "mInputShown=true" in shell("dumpsys input_method | grep mInputShown", check=False):
            wait("keyboard_header_view_holder")
            time.sleep(0.5)
            shell("input keyevent BACK")
            time.sleep(0.5)
        # A slow emulator loses a key now and then.
        there = wait(wanted).text
        if there == text or there == "•" * len(text):
            return
        print("typing again:", wanted, len(there), "of", len(text), flush=True)
        tap_below(wanted)
        clear(len(there))
    raise AssertionError(f"couldn't type into {wanted!r}")


def scroll():
    shell("input swipe 500 1600 500 700 300")
    time.sleep(0.5)


def tap_below(wanted):
    """What may need scrolling to."""
    for _ in range(4):
        try:
            return tap(wait(wanted, 4))
        except AssertionError:
            scroll()
    raise AssertionError(f"never saw {wanted!r}")


def finger():
    adb("emu", "finger", "touch", "1")
    time.sleep(0.3)
    adb("emu", "finger", "remove", check=False)


def through(steps, wanted, seconds=60):
    """Goes through Android's own sheets, whose words change, until `wanted`."""
    end = time.time() + seconds
    pressed = {}
    while time.time() < end:
        nodes = screen()
        if find(PROMPT, nodes):
            finger()
            time.sleep(1)
            continue
        if found := find(wanted, nodes):
            return found
        for step in steps:
            n = find(step, nodes)
            if n and time.time() - pressed.get(step, 0) > 8:
                pressed[step] = time.time()
                picture("sheet")
                tap(n)
                break
        time.sleep(0.5)
    raise AssertionError(f"never got to {wanted!r}")


# ---- the emulator ----


class Emulator:
    def __init__(self, folder):
        self.folder = folder
        env = dict(os.environ, ANDROID_AVD_HOME=str(folder), ANDROID_HOME=str(SDK))
        subprocess.run([SDK / "cmdline-tools/latest/bin/avdmanager", "-s", "create", "avd", "-n", "obscura", "-k", IMAGE, "-d", "pixel_7"],
                       input=b"no\n", env=env, check=True, capture_output=True)
        config = folder / "obscura.avd/config.ini"
        kept = [l for l in config.read_text().splitlines() if not l.startswith(("disk.dataPartition.size", "hw.ramSize", "hw.keyboard"))]
        config.write_text("\n".join(kept + ["disk.dataPartition.size=4G", "hw.ramSize=4096", "hw.keyboard=yes", ""]))
        self.env = env
        self.log = open(OUT / "emulator.log", "w")
        # Makes the key that the emulator lets in, which it only looks for as it starts.
        subprocess.run([SDK / "platform-tools/adb", "start-server"], check=True, capture_output=True)
        self.start()

    def start(self):
        self.process = subprocess.Popen(
            [SDK / "emulator/emulator", "-avd", "obscura", "-port", SERIAL.split("-")[1], "-no-window", "-no-audio", "-no-boot-anim",
             "-no-snapshot", "-no-metrics", *GRAPHICS], env=self.env, stdout=self.log, stderr=self.log)

    def ready(self):
        try:
            self.wait()
        except RuntimeError as e:
            print("starting the emulator again:", e, flush=True)
            self.stop()
            self.start()
            self.wait()

    def wait(self):
        end = time.time() + 180
        while time.time() < end:
            if self.process.poll() is not None:
                raise RuntimeError("the emulator stopped: see emulator.log")
            # The launcher too: Android can still restart itself after it says it's up.
            if adb("shell", "getprop sys.boot_completed", check=False) == "1" and any("launcher" in (n.package or "") for n in screen()):
                time.sleep(3)
                if "not found" not in adb("shell", "service check lock_settings", check=False):
                    return
            time.sleep(2)
        raise RuntimeError("the emulator didn't start")

    def stop(self):
        try:
            adb("emu", "kill", check=False)
            self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def locked():
    return "isKeyguardShowing=true" in shell("dumpsys window | grep -m1 isKeyguardShowing", check=False)


def enrol():
    """A screen lock and a finger, through Android's settings."""
    shell("svc power stayon true; settings put system screen_off_timeout 1800000")
    shell(f"locksettings set-pin {PIN}")
    time.sleep(3)
    end = time.time() + 150
    opened = 0
    while time.time() < end:
        # A phone that has only just started may lock once it has a PIN.
        if locked():
            shell("input keyevent WAKEUP; wm dismiss-keyguard")
            time.sleep(1.5)
            shell(f"input text {PIN}; input keyevent ENTER")
            time.sleep(2)
            continue
        nodes = screen()
        if not any(n.package == "com.android.settings" for n in nodes) and time.time() - opened > 10:
            opened = time.time()
            shell("am start -W -a android.settings.FINGERPRINT_ENROLL")
            continue
        if find(re.compile(r"(?i)fingerprint added.*|.*added"), nodes):
            tap(find(re.compile(r"(?i)done|next"), nodes) or nodes[0])
            return shell("input keyevent HOME")
        # Only the field where the PIN goes.
        if any(n.kind == "EditText" for n in nodes) or find(re.compile(r"(?i)(re-?)?enter your (device )?pin.*"), nodes):
            shell(f"input text {PIN}")
            shell("input keyevent ENTER")
        elif n := find(re.compile(r"(?i)i agree|agree|more|next|start|continue|ok"), nodes):
            tap(n)
        else:
            finger()
        time.sleep(0.7)
    picture("no finger")
    raise AssertionError("couldn't enrol a finger")


# ---- the steps ----


def step(name):
    def wrap(run):
        run.title = name
        return run
    return wrap


@step("make an account, with a finger to unlock it")
def create(env):
    shell(f"am start -W -n {APP}/obscura.app.MainActivity")
    tap("I have an invitation")
    type_in("Server", env["server"])
    type_in("Invitation", env["invite"])
    type_in("Master password", MASTER)
    type_in("Again", MASTER)
    tap_below("Create account")
    wait(PROMPT, 40)
    picture("finger")
    finger()
    wait("kit Secret key")
    picture("kit")
    tap_below("tick")
    tap("Done")
    wait(re.compile("Nothing here yet.*"))
    assert not find("status"), "not synced"


@step("add a login with a code")
def add(env):
    for name, user, site in [("Test site", "me", env["site"]), ("Plain site", "plain", "https://localhost")]:
        tap("Add")
        type_in("Name", name)
        type_in("Username", user)
        type_in("Password", "hunter2-test")
        type_in("Add website", site)
        if name == "Test site":
            type_in("Add code", "JBSWY3DPEHPK3PXP")
            shell("input keyevent BACK")
            tap("Keep editing")
        tap_below("Save")
        wait(re.compile("Used for"))
        if name == "Test site":
            assert re.fullmatch(r"\d{3} \d{3}", wait("code").text)
            assert find("value Password").text == "•" * 10
        picture("item")
        tap("Back")
    wait("Plain site")
    picture("home")


@step("how new passwords are made")
def recipe(env):
    tap("Settings")
    tap("How new passwords are made")
    wait("example")
    picture("recipe")
    tap("Back")
    tap("Back")
    tap("Add")
    tap("Generate a pass phrase")
    made = wait("Password").text
    assert re.fullmatch(r"[a-z]+(-[a-z]+){4}", made), made
    tap("Generate a password")
    made = wait("Password").text
    assert re.fullmatch(r"[A-Za-z2-9!#$%&*+=?@^_-]{20}", made), made
    picture("generated")
    tap("Cancel")
    tap("Discard")


@step("lock when left, and unlock with a finger")
def lock(env):
    shell("input keyevent HOME")
    time.sleep(7)
    shell(f"am start -W -n {APP}/obscura.app.MainActivity")
    # It asks by itself, on top of the lock screen.
    wait(PROMPT)
    assert "Couldn't keep" not in adb("logcat", "-d", "-s", "Obscura"), "the finger wasn't kept"
    through([], "Test site")


@step("be Android's choice for passkeys and passwords")
def choose(env):
    for key, service in [("credential_service", "CredentialsService"), ("credential_service_primary", "CredentialsService"), ("autofill_service", "FillService")]:
        shell(f"settings put secure {key} {APP}/obscura.app.{service}")
    tap("Settings")
    wait("filling")
    picture("settings")


def browse(url):
    shell(f"am start -W -a android.intent.action.VIEW -d '{url}' com.android.chrome")


@step("make a passkey in Chrome, and sign in with it")
def passkey(env):
    # Chrome asks new people things; this skips them.
    shell("am set-debug-app --persistent com.android.chrome")
    shell("echo 'chrome --disable-fre --no-first-run --no-default-browser-check"
          # On by itself from Chrome 137; the emulator's is older.
          " --enable-features=AutofillVirtualViewStructureAndroid:skip_compatibility_check/skip_all_checks' > /data/local/tmp/chrome-command-line")
    browse(env["site"] + "/passkey")
    skip = [re.compile("(?i)use without an account|no thanks|not now|got it|dismiss")]
    through(skip, "Make passkey", 90)
    tap("Make passkey")
    save = through([re.compile("(?i)continue|create|save|create passkey|save passkey"), *skip], "Save as a new item")
    picture("make")
    tap(save)
    through(skip, "Made it", 30)
    tap("Use passkey")
    through([re.compile("(?i)continue|sign.?in|use passkey"), re.compile(r"me@example\.com"), *skip], "Signed in")
    picture("signed in")


@step("have Chrome ask Android for passwords")
def switch(env):
    tap("Customize and control Google Chrome")
    tap_below("Settings")
    tap_below("Autofill services")
    tap(re.compile("(?i)autofill using another service"))
    time.sleep(2)
    picture("chrome settings")
    # It restarts to change.
    if n := find(re.compile("(?i)restart( chrome)?|ok|continue|relaunch")):
        tap(n)
        time.sleep(3)


@step("fill a password in Chrome")
def fill(env):
    browse(env["site"] + "/login")
    tap("User", 30)
    time.sleep(2)
    picture("suggestions")
    # The keyboard shows what Obscura suggests, but doesn't tell tests about it.
    tap("keyboard_header_view_holder")
    through([], "Test site", 40)
    picture("choose")
    tap("Test site")
    # Android doesn't say which port, so to Obscura this is somewhere new.
    through(["Fill just this once"], "Go", 30)
    picture("filled")
    tap("Go")
    # Chrome doesn't always tell tests what a new page says, but the site knows.
    end = time.time() + 20
    while "right me" not in (log := (OUT / "site.log").read_text()):
        assert time.time() < end and "wrong" not in log, "the site didn't get the right login"
        time.sleep(0.5)
    picture("welcome")


@step("see the passkey in the app")
def seen(env):
    shell(f"am start -W -n {APP}/obscura.app.MainActivity")
    through([re.compile("Back")], "Test site")
    wait("localhost")
    picture("home again")


@step("put a login in a folder, change it and delete it")
def folders(env):
    tap("Organise")
    tap("tick Plain site")
    tap_below("Shopping")
    tap("move")
    wait(re.compile("Tick items.*"))
    picture("organise")
    tap("Back")
    tap("Shopping")
    wait("Plain site")
    picture("folder")
    tap("Plain site")
    tap("Edit")
    type_in("Name", "Plain site two")
    tap("Save")
    wait("Plain site two")
    tap_below("Delete")
    picture("delete")
    wait("Delete this item?")
    tap("Delete")
    wait("Test site")
    assert not find("Shopping"), "its folder is still there"


@step("change the master password")
def change(env):
    tap("Settings")
    tap_below("Change the master password")
    # Strong, but famous.
    for bad, why in [("correct horse battery staple", ".*stolen passwords.*"), (NEXT, None)]:
        type_in("Now", MASTER)
        type_in("Next", bad)
        type_in("Again", bad)
        tap_below("Change it")
        if why:
            wait(re.compile(why), 30)
            picture("breached")
            for field in ("Now", "Next", "Again"):
                tap_below(field)
                clear(len(bad))
                shell("input keyevent BACK")
                time.sleep(0.5)
    through([], "Everything has new keys.", 40)
    picture("changed")
    tap("Back")
    wait("Test site")
    shell("input keyevent HOME")
    time.sleep(7)
    shell(f"am start -W -n {APP}/obscura.app.MainActivity")
    # The finger opens the new keys.
    wait(PROMPT)
    through([], "Test site")
    assert not find("status"), "not synced"


@step("start the release build, engine and all")
def release(env):
    """It's shrunk, which can lose what Rust looks for by name. It won't talk to a
    server without https, so go as far as making the keys and failing to connect."""
    apk = ROOT / "android/app/build/outputs/apk/release/app-release.apk"
    adb("install", "-r", apk, timeout=180)
    shell(f"am start -W -n {APP.removesuffix('.debug')}/obscura.app.MainActivity")
    tap("I have an invitation")
    type_in("Server", env["server"].replace("http:", "https:"))
    type_in("Invitation", "none")
    type_in("Master password", MASTER)
    type_in("Again", MASTER)
    tap_below("Create account")
    said = wait("problem", 40).text
    assert "reach" in said, said


STEPS = [create, add, recipe, lock, choose, passkey, switch, fill, seen, folders, change, release]


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    failed = []
    running = []
    with tempfile.TemporaryDirectory(prefix="obscura-android-") as temp:
        temp = pathlib.Path(temp)
        emulator = Emulator(temp)
        try:
            port, site = free_port(), free_port()
            key = temp / "key"
            key.write_text(secrets.token_hex(32))
            env = dict(server=f"http://127.0.0.1:{port}", site=f"http://localhost:{site}")
            serving = dict(os.environ, OBSCURA_ORIGIN=env["server"], OBSCURA_LISTEN=f"127.0.0.1:{port}",
                           OBSCURA_DB=str(temp / "o.db"), OBSCURA_KEY_FILE=str(key))
            binary = ROOT / "target/debug/obscura-server"
            running += [subprocess.Popen([binary], env=serving, stdout=open(OUT / "server.log", "w"), stderr=subprocess.STDOUT),
                        subprocess.Popen([sys.executable, ROOT / "apple/UITests/site.py", str(site)], stdout=open(OUT / "site.log", "w"), stderr=subprocess.STDOUT)]
            emulator.ready()
            print("emulator ready", flush=True)
            env["invite"] = subprocess.run([binary, "invite", "Test"], env=serving, capture_output=True, text=True, check=True).stdout.strip()
            for p in (port, site):
                adb("reverse", f"tcp:{p}", f"tcp:{p}")
            shell("settings put global window_animation_scale 0; settings put global transition_animation_scale 0; settings put global animator_duration_scale 0; settings put secure show_ime_with_hard_keyboard 0")
            print("Chrome", shell("dumpsys package com.android.chrome | grep -m1 versionName"), flush=True)
            enrol()
            adb("install", "-r", ROOT / "android/app/build/outputs/apk/debug/app-debug.apk", timeout=180)
            for s in STEPS:
                try:
                    s(env)
                    print(" ", s.title, flush=True)
                except Exception as e:
                    print("FAILED", s.title, "-", repr(e)[:300], flush=True)
                    picture("FAILED " + s.__name__)
                    (OUT / f"{pictures:02} {s.__name__}.txt").write_text("\n".join(map(repr, screen())))
                    failed.append(s.title)
                    if s is create:
                        break
        except Exception:
            picture("stopped")
            (OUT / "stopped.txt").write_text("\n".join(map(repr, screen())))
            raise
        finally:
            try:
                (OUT / "logcat.txt").write_text(adb("logcat", "-d", check=False))
            except subprocess.TimeoutExpired:
                pass
            emulator.stop()
            for p in running:
                p.terminate()
    print("FAILED: " + ", ".join(failed) if failed else "all passed")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
