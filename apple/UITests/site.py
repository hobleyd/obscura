"""A website with passkeys and a login form, for ObscuraUITests. It checks
passkeys as a real one would, with `cryptography`."""

import base64, hashlib, http.server, json, secrets, sys, urllib.parse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PORT = int(sys.argv[1])
ORIGIN = f"http://localhost:{PORT}"
challenge, keys = "", {}

LOGIN = "<h1>Login</h1><form action=/check method=post><input name=user autocomplete=username placeholder=User><br><input name=pw type=password autocomplete=current-password placeholder=Password><br><button>Go</button></form>"
PASSKEY = """<h1>Passkeys</h1><button id=make>Make passkey</button> <button id=use>Use passkey</button><p id=out>Ready</p><script>
const un = (t) => Uint8Array.from(atob(t.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
const go = (kind) => async () => {
  out.textContent = "Asking";
  try {
    const challenge = un(await (await fetch("/challenge")).text());
    const publicKey = kind === "create"
      ? { rp: { id: "localhost", name: "Test" }, user: { id: un("dXNlcg"), name: "me@example.com", displayName: "Me" }, challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { residentKey: "required", userVerification: "required" } }
      : { rpId: "localhost", challenge, userVerification: "required" };
    const c = await navigator.credentials[kind]({ publicKey });
    out.textContent = await (await fetch("/" + kind, { method: "POST", body: JSON.stringify(c) })).text();
  } catch (e) { out.textContent = "Error " + e.name + ": " + e.message; }
};
make.onclick = go("create"); use.onclick = go("get");
</script>"""


def un(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def check(kind, answer):
    r = answer["response"]
    client = json.loads(un(r["clientDataJSON"]))
    assert client["type"] == f"webauthn.{kind}" and client["challenge"] == challenge and client["origin"] == ORIGIN, client
    data = un(r["authenticatorData"])
    assert data[:32] == hashlib.sha256(b"localhost").digest() and data[32] & 5 == 5, "not present and verified"
    if kind == "create":
        keys[answer["id"]] = serialization.load_der_public_key(un(r["publicKey"]))
        return "Made it"
    signed = data + hashlib.sha256(un(r["clientDataJSON"])).digest()
    keys[answer["id"]].verify(un(r["signature"]), signed, ec.ECDSA(hashes.SHA256()))
    assert un(r["userHandle"]) == b"user"
    return "Signed in"


class Site(http.server.BaseHTTPRequestHandler):
    def answer(self, text, page=False):
        self.send_response(200)
        self.send_header("Content-Type", "text/html" if page else "text/plain")
        self.end_headers()
        head = "<!doctype html><meta name=viewport content='width=device-width'><style>*{font-size:20px;margin:6px}</style><title>Test</title>"
        self.wfile.write(((head if page else "") + text).encode())

    def do_GET(self):
        global challenge
        if self.path == "/challenge":
            challenge = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
            return self.answer(challenge)
        self.answer({"/login": LOGIN, "/passkey": PASSKEY}.get(self.path.split("?")[0], "?"), page=True)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path == "/check":
            who = urllib.parse.parse_qs(body)
            right = who.get("pw") == ["hunter2-test"] and who.get("user") in (["me"], ["plain"])
            print("right" if right else "wrong", *who.get("user", []), flush=True)
            return self.answer(f"<p>Welcome {who['user'][0]}</p>" if right else "<p>Wrong</p>", page=True)
        try:
            self.answer(check(self.path[1:], json.loads(body)))
        except (AssertionError, InvalidSignature, KeyError, ValueError) as e:
            self.answer(f"Refused: {type(e).__name__} {e}")


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Site).serve_forever()
