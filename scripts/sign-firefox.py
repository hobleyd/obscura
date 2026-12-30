#!/usr/bin/env python3
"""Builds the Firefox extension from the current commit, has Mozilla sign it, and
leaves the .xpi in target/signed. It isn't listed in Mozilla's store. Run it again
if it's interrupted: it picks up where it was.

The first run asks for the API key from
https://addons.mozilla.org/developers/addon/api/key/ and keeps it in
~/.config/obscura/amo.json, readable only by you.
"""

import base64, getpass, hashlib, hmac, io, json, os, pathlib, secrets, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request, uuid, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = "https://addons.mozilla.org"
KEY = pathlib.Path.home() / ".config/obscura/amo.json"
ADDON = "{bc01ae2e-de8d-46c7-8395-8c7f7d214a09}"
PAUSE = 10
NOTES = """Built with ./scripts/build-extension.sh; README.md, "Browser extensions", says what it needs.
Only wasm/ is generated, from the Rust in crates/ by cargo and wasm-bindgen.
For the same version number: OBSCURA_BUILD=%s ./scripts/build-extension.sh"""


class Refused(Exception):
    def __init__(self, status, said):
        super().__init__(f"Mozilla answered {status}: {said}")
        self.status = status


class SameSite(urllib.request.HTTPRedirectHandler):
    """A redirect elsewhere would otherwise be given the token."""

    def redirect_request(self, req, fp, code, msg, headers, url):
        if not url.startswith(SITE + "/"):
            raise SystemExit(f"Mozilla's server redirected somewhere unexpected: {url}")
        return super().redirect_request(req, fp, code, msg, headers, url)


opener = urllib.request.build_opener(SameSite)


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def api_key():
    if not KEY.exists():
        print("From https://addons.mozilla.org/developers/addon/api/key/")
        key = {"issuer": input("JWT issuer: ").strip(), "secret": getpass.getpass("JWT secret (not shown): ").strip()}
        if not all(key.values()):
            raise SystemExit("Both are needed.")
        KEY.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump(key, f)
    if KEY.stat().st_mode & 0o077:
        raise SystemExit(f"Others can read {KEY}. Run: chmod 600 {KEY}")
    return json.loads(KEY.read_text())


def token(key):
    part = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
    now = int(time.time())
    claims = {"iss": key["issuer"], "jti": secrets.token_hex(16), "iat": now, "exp": now + 120}
    text = part(b'{"alg":"HS256","typ":"JWT"}') + b"." + part(json.dumps(claims).encode())
    return (text + b"." + part(hmac.new(key["secret"].encode(), text, hashlib.sha256).digest())).decode()


def ask(key, method, url, body=None, files=None, fields=()):
    """`body` goes as JSON, `files` and `fields` as a form. Gives the answer's bytes."""
    url = urllib.parse.urljoin(SITE + "/api/v5/addons/", url)
    if not url.startswith(SITE + "/"):
        raise SystemExit(f"unexpected address: {url}")
    headers = {"Authorization": "JWT " + token(key), "User-Agent": "sign-firefox"}
    data = None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    elif files:
        edge = uuid.uuid4().hex
        form = b""
        for name, value in fields:
            form += f'--{edge}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        for name, (filename, content) in files.items():
            form += (f'--{edge}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                     "Content-Type: application/zip\r\n\r\n").encode() + content + b"\r\n"
        data, headers["Content-Type"] = form + f"--{edge}--\r\n".encode(), f"multipart/form-data; boundary={edge}"
    try:
        with opener.open(urllib.request.Request(url, data, headers, method=method), timeout=120) as answer:
            return answer.read()
    except urllib.error.HTTPError as e:
        said = e.read().decode(errors="replace")[:1000]
        if e.code == 401:
            said += f"\nIf the key is wrong or was revoked, delete {KEY} and run this again."
        raise Refused(e.code, said) from None
    except urllib.error.URLError as e:
        raise SystemExit(f"Can't reach Mozilla: {e.reason}. Run this again later.") from None


def wait(check, minutes, late):
    end = time.monotonic() + minutes * 60
    while not (found := check()):
        if time.monotonic() > end:
            raise SystemExit(late)
        time.sleep(PAUSE)
    return found


def submit(key, package, build):
    print("Uploading")
    sent = json.loads(ask(key, "POST", "upload/", files={"upload": (package.name, package.read_bytes())}, fields=[("channel", "unlisted")]))
    path = f"upload/{uuid.UUID(sent['uuid'])}/"

    def checked():
        now = json.loads(ask(key, "GET", path))
        return now if now["processed"] else None

    result = wait(checked, 10, "Mozilla is still checking it. Run this again later.")
    if not result["valid"]:
        wrong = [m for m in result["validation"].get("messages", []) if m.get("type") == "error"]
        raise SystemExit("Mozilla's checks failed:\n" + "\n".join(f"- {m.get('message')} {m.get('file') or ''}" for m in wrong))
    ask(key, "PUT", f"addon/{urllib.parse.quote(ADDON)}/", {"version": {"upload": result["uuid"], "approval_notes": NOTES % build}})


def same_files(signed, ours):
    """Mozilla adds its signature and should change nothing else."""
    def read(z):
        return {n: z.read(n) for n in z.namelist() if not n.endswith("/") and not n.startswith("META-INF/")}

    with zipfile.ZipFile(io.BytesIO(signed)) as a, zipfile.ZipFile(ours) as b:
        if "META-INF/mozilla.rsa" not in a.namelist():
            raise SystemExit("What Mozilla sent isn't signed.")
        return read(a) == read(b)


def main():
    if git("status", "--porcelain"):
        raise SystemExit("Commit your changes first: Mozilla is sent the source of the current commit.")
    if git("rev-parse", "--is-shallow-repository") == "true":
        raise SystemExit("The version comes from the number of commits, so this needs all of them: git fetch --unshallow")
    # Mozilla signs a version number only once, so each commit has its own.
    build = git("rev-list", "--count", "HEAD")
    key = api_key()

    print("Building")
    subprocess.run([ROOT / "scripts/build-extension.sh"], check=True, stdout=subprocess.DEVNULL, env=dict(os.environ, OBSCURA_BUILD=build))
    [package] = (ROOT / "target/extension").glob("obscura-firefox-*.zip")
    version = json.loads((ROOT / "target/extension/firefox/manifest.json").read_text())["version"]
    path = f"addon/{urllib.parse.quote(ADDON)}/versions/v{version}/"

    def look():
        try:
            return json.loads(ask(key, "GET", path))
        except Refused as e:
            if e.status == 404:
                return None
            raise

    there = look()
    if there is None:
        submit(key, package, build)
        there = wait(look, 2, "Mozilla took it but doesn't show it yet. Run this again later.")
    if not there.get("source"):
        print("Sending the source")
        source = subprocess.run(["git", "archive", "--format=zip", "HEAD"], cwd=ROOT, check=True, capture_output=True).stdout
        ask(key, "PATCH", path, files={"source": (f"obscura-{version}-source.zip", source)})

    print("Waiting for the signature")

    def signed():
        file = look()["file"]
        if file["status"] == "disabled":
            raise SystemExit(f"Mozilla rejected version {version}. They'll have emailed you why.")
        return file if file["status"] == "public" else None

    file = wait(signed, 15, "Mozilla hasn't signed it yet; someone may be reviewing it. Run this again later.")
    content = ask(key, "GET", file["url"])
    if file["hash"] != "sha256:" + hashlib.sha256(content).hexdigest():
        raise SystemExit("The download doesn't match Mozilla's hash. Run this again.")
    if not same_files(content, package):
        raise SystemExit("The signed extension isn't the same as the one built here, so it wasn't kept. "
                         "If your Rust version changed since it was sent, make a new commit and sign that.")
    out = ROOT / "target/signed" / f"obscura-{version}.xpi"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(content)
    print(f"Signed: {out}\nOpen it in Firefox (Ctrl+O), and choose Add. It replaces an older one and keeps its data.")


if __name__ == "__main__":
    try:
        main()
    except Refused as e:
        sys.exit(str(e))
    except KeyboardInterrupt:
        sys.exit("\nStopped. Run it again to carry on.")
