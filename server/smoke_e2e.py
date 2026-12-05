#!/usr/bin/env python3
"""Self-contained end-to-end smoke test for the swarm MCP server.

Spins up an isolated instance (temporary state dir, dedicated test port),
then exercises: OAuth discovery, DCR, PKCE approval (incl. wrong-password
rejection), token exchange + refresh rotation, MCP initialize / tools/list,
a real run_command, guardrail denials, secret-file read refusal, and the
unauthenticated 401. Prints PASS/FAIL per check and ALL_PASS at the end.
"""
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("SWARM_TEST_PORT", "17676"))
BASE = f"http://127.0.0.1:{PORT}"
PASSWORD = "smoke-test-password"
REDIRECT = "https://example.invalid/oauth2callback"


def req(method, url, data=None, headers=None, raw=False):
    body = None
    h = dict(headers or {})
    if data is not None:
        if isinstance(data, (dict, list)):
            body = json.dumps(data).encode()
            h["Content-Type"] = "application/json"
        elif isinstance(data, str):
            body = data.encode()
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            body = data
    r = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            b = resp.read()
            return resp.status, resp.headers, b if raw else json.loads(b or b"{}")
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            return e.code, e.headers, b if raw else json.loads(b or b"{}")
        except Exception:
            return e.code, e.headers, b


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="swarm-smoke-")
    state = os.path.join(tmp, "state")
    work = os.path.join(tmp, "work")
    os.makedirs(state)
    os.makedirs(work)
    salt = secrets.token_hex(16)
    digest = hashlib.sha256((salt + PASSWORD).encode()).hexdigest()
    with open(os.path.join(state, "auth.json"), "w", encoding="utf-8") as f:
        json.dump({"salt": salt, "owner_pw_sha256": digest}, f)
    with open(os.path.join(tmp, "api-key.txt"), "w", encoding="utf-8") as f:
        f.write("dummy-secret-for-refusal-test")
    deny_file = os.path.join(tmp, "deny_extra.json")
    with open(deny_file, "w", encoding="utf-8") as f:
        json.dump([[r"\bprod-internal\b", "custom deny rule"]], f)

    env = dict(os.environ)
    env.update({
        "SWARM_STATE_DIR": state,
        "SWARM_MCP_PORT": str(PORT),
        "SWARM_READ_ROOTS": tmp,
        "SWARM_WRITE_ROOTS": work,
        "SWARM_DENY_FILE": deny_file,
    })
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "mcp_server.py")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    ok = []
    try:
        for _ in range(50):
            try:
                s, _, _ = req("GET", BASE + "/healthz", raw=True)
                break
            except Exception:
                time.sleep(0.2)
        # 1 discovery
        s, _, d = req("GET", BASE + "/.well-known/oauth-authorization-server")
        ok.append(("discovery", s == 200 and d.get("registration_endpoint", "").endswith("/register")))
        s, _, d = req("GET", BASE + "/.well-known/oauth-protected-resource")
        ok.append(("resource_meta", s == 200 and d.get("resource", "").endswith("/mcp")))
        # 2 DCR
        s, _, d = req("POST", BASE + "/register", {"redirect_uris": [REDIRECT], "client_name": "smoke-test"})
        cid, csecret = d.get("client_id", ""), d.get("client_secret", "")
        ok.append(("dcr", s == 201 and cid.startswith("swarm-")))
        # 3 authorize with PKCE
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT,
                                    "code_challenge": challenge, "code_challenge_method": "S256", "state": "xyz"})
        s, _, _ = req("GET", BASE + "/authorize?" + q, raw=True)
        ok.append(("authorize_form", s == 200))
        form = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": REDIRECT,
                                       "code_challenge": challenge, "code_challenge_method": "S256",
                                       "state": "xyz", "password": PASSWORD})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        opener = urllib.request.build_opener(NoRedirect)
        r = urllib.request.Request(BASE + "/authorize", data=form.encode(), method="POST",
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        loc, code = "", ""
        try:
            opener.open(r, timeout=30)
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "")
            code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("code", [""])[0]
        ok.append(("authorize_code", bool(code)))
        form_bad = urllib.parse.urlencode({"client_id": cid, "redirect_uri": REDIRECT, "password": "wrong"})
        s, _, _ = req("POST", BASE + "/authorize", form_bad, raw=True)
        ok.append(("authorize_bad_pw_denied", s == 403))
        # 4 token + refresh rotation
        form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
                                       "client_id": cid, "client_secret": csecret, "code_verifier": verifier})
        s, _, d = req("POST", BASE + "/token", form)
        access, refresh = d.get("access_token", ""), d.get("refresh_token", "")
        ok.append(("token", s == 200 and bool(access) and bool(refresh)))
        form = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": refresh,
                                       "client_id": cid, "client_secret": csecret})
        s, _, d2 = req("POST", BASE + "/token", form)
        ok.append(("refresh_rotate", s == 200 and bool(d2.get("access_token"))))
        access = d2.get("access_token", access)
        # 5 MCP
        H = {"Authorization": f"Bearer {access}"}
        s, _, d = req("POST", BASE + "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, H)
        ok.append(("mcp_init", s == 200 and d.get("result", {}).get("protocolVersion") == "2025-11-25"))
        s, _, d = req("POST", BASE + "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, H)
        tools = [t["name"] for t in d.get("result", {}).get("tools", [])]
        ok.append(("tools_list", tools == ["run_command", "manage_task", "read_file", "write_file", "list_dir"]))

        def call(name, args, i):
            s, _, d = req("POST", BASE + "/mcp", {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                                  "params": {"name": name, "arguments": args}}, H)
            res = d.get("result", {})
            txt = res.get("content", [{}])[0].get("text", "")
            return txt, res.get("isError", False)

        txt, err = call("run_command", {"CommandLine": "echo SWARM_EXEC_OK && hostname"}, 3)
        ok.append(("run_command", "SWARM_EXEC_OK" in txt and not err))
        txt, err = call("run_command", {"CommandLine": "sudo ls /"}, 4)
        ok.append(("guardrail_sudo", err and "denied" in txt))
        txt, err = call("run_command", {"CommandLine": "rm -rf /tmp/x"}, 5)
        ok.append(("guardrail_rmrf", err and "denied" in txt))
        txt, err = call("run_command", {"CommandLine": "echo prod-internal"}, 6)
        ok.append(("guardrail_custom_deny_file", err and "denied" in txt))
        txt, err = call("read_file", {"AbsolutePath": os.path.join(tmp, "api-key.txt")}, 7)
        ok.append(("secret_read_refused", err))
        s, _, _ = req("POST", BASE + "/mcp", {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}, raw=True)
        ok.append(("mcp_401_without_token", s == 401))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    for name, passed in ok:
        print(("PASS" if passed else "FAIL"), name)
    print("ALL_PASS" if ok and all(p for _, p in ok) else "SOME_FAILED")
    return 0 if ok and all(p for _, p in ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
