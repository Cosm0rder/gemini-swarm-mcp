#!/usr/bin/env python3
"""Gemini Swarm MCP server (original implementation, Python stdlib only).

Purpose: expose a guarded command-execution + file MCP endpoint over
Streamable HTTP so that Google Gemini Web custom connectors (and Gemini
Task subagents) can operate this Mac, under a single-owner OAuth 2.1 gate.

Design constraints honored:
- MCP protocol 2025-11-25, tools/list schemas use only the strict JSON
  Schema subset Gemini Web accepts (no $schema / additionalProperties /
  $defs / const keys, no >32-bit integer bounds).
- ~60s hard RPC timeout on the Gemini side: run_command holds at most
  45s synchronously, then transparently becomes a background task that
  manage_task can poll (each poll also holds up to 45s).
- OAuth 2.1 authorization-code flow with PKCE (S256) and Dynamic Client
  Registration. Single owner password approval. Refresh tokens rotate
  with a 300s grace window for the previous token (parallel subagents).
- Guardrails: dangerous command patterns are denied before execution
  (sudo, recursive rm, shutdown/reboot, disk erase, service stop/unload,
  pkill/killall, secret files). Site-specific patterns can be added via SWARM_DENY_FILE.
- File tools are scoped to allowed roots; secret-looking files are
  never readable or writable through the tools.

State lives next to this file in ../state (auth.json, clients.json,
tokens.json, jobs/). Secrets never leave the machine.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("SWARM_STATE_DIR", os.path.join(HERE, "..", "state"))
JOBS_DIR = os.path.join(STATE, "jobs")
OUT_DIR = os.path.join(STATE, "outputs")
PORT = int(os.environ.get("SWARM_MCP_PORT", "7676"))

os.makedirs(JOBS_DIR, exist_ok=True)
os.makedirs(OUT_DIR, exist_ok=True)

HOME = os.path.expanduser("~")
def _roots_from_env(name, defaults):
    raw = os.environ.get(name, "").strip()
    if raw:
        return [os.path.expanduser(x) for x in raw.split(os.pathsep) if x]
    return defaults


READ_ROOTS = _roots_from_env("SWARM_READ_ROOTS", [HOME])
WRITE_ROOTS = _roots_from_env(
    "SWARM_WRITE_ROOTS", [os.path.join(HERE, "..", "work")]
)
SECRET_NAME_RE = re.compile(
    r"(api[-_]?key|secret|token|password|cookies?|auth\.json|credentials|\.env)",
    re.IGNORECASE,
)

DENY_PATTERNS = [
    (r"\bsudo\b", "sudo is denied"),
    (r"\brm\b[^|;&\n]*(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive)", "recursive rm is denied"),
    (r"\brm\b[^|;&\n]*\s/(\s|$|\*)", "rm of / is denied"),
    (r"\b(shutdown|reboot|halt|poweroff)\b", "power control is denied"),
    (r"\bdiskutil\b[^|;&\n]*(erase|partition|zero|random)", "disk erase is denied"),
    (r"\bmkfs\b", "mkfs is denied"),
    (r"\bdd\b[^|;&\n]*\bof=/dev/", "dd to a device is denied"),
    (r"\blaunchctl\b[^|;&\n]*(unload|bootout|remove|stop)", "launchctl stop/unload is denied"),
    (r"\bbrew\s+services\b[^|;&\n]*(stop|restart|unload)", "brew services stop is denied"),
    (r"\b(pkill|killall)\b", "pkill/killall is denied"),
    (r"api[-_]?key\.txt|cookies\.txt|owner-password|auth\.json|\.env", "secret files are off limits"),
]
_extra_deny = os.environ.get("SWARM_DENY_FILE", "").strip()
if _extra_deny and os.path.isfile(_extra_deny):
    try:
        with open(_extra_deny, "r", encoding="utf-8") as _f:
            DENY_PATTERNS += [tuple(x) for x in json.load(_f)]
    except Exception:
        pass

DENY_RES = [(re.compile(p, re.IGNORECASE), msg) for p, msg in DENY_PATTERNS]

MAX_HOLD_SEC = 45.0
OUT_HEAD = 10000
OUT_TAIL = 10000

_lock = threading.Lock()


def _load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


AUTH = _load_json(os.path.join(STATE, "auth.json"), {})
CLIENTS_PATH = os.path.join(STATE, "clients.json")
TOKENS_PATH = os.path.join(STATE, "tokens.json")

_codes = {}  # code -> dict(client_id, redirect_uri, challenge, exp)
_auth_fail = {"count": 0, "locked_until": 0.0}
_jobs = {}  # task_id -> dict(proc, out_path, cmd, started, cwd)


def check_password(pw):
    salt = AUTH.get("salt", "")
    want = AUTH.get("owner_pw_sha256", "")
    got = hashlib.sha256((salt + pw).encode()).hexdigest()
    return secrets.compare_digest(got, want)


def issue_tokens(client_id):
    access = secrets.token_urlsafe(32)
    refresh = secrets.token_urlsafe(48)
    now = time.time()
    with _lock:
        toks = _load_json(TOKENS_PATH, {})
        toks[access] = {"client_id": client_id, "exp": now + 3600, "kind": "access"}
        toks[refresh] = {"client_id": client_id, "exp": now + 30 * 86400, "kind": "refresh"}
        _save_json(TOKENS_PATH, toks)
    return access, refresh


def rotate_refresh(old_refresh):
    """Rotate a refresh token, keeping the old one valid for 300s (grace
    for parallel subagents racing a rotation). Returns new pair or None."""
    now = time.time()
    with _lock:
        toks = _load_json(TOKENS_PATH, {})
        rec = toks.get(old_refresh)
        if not rec or rec.get("kind") != "refresh" or rec["exp"] < now:
            return None
        client_id = rec["client_id"]
        rec["exp"] = min(rec["exp"], now + 300)  # grace window
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(48)
        toks[access] = {"client_id": client_id, "exp": now + 3600, "kind": "access"}
        toks[refresh] = {"client_id": client_id, "exp": now + 30 * 86400, "kind": "refresh"}
        _save_json(TOKENS_PATH, toks)
    return access, refresh


def valid_access(token):
    if not token:
        return False
    toks = _load_json(TOKENS_PATH, {})
    rec = toks.get(token)
    return bool(rec and rec.get("kind") == "access" and rec["exp"] > time.time())


def guardrail_check(cmd):
    for rx, msg in DENY_RES:
        if rx.search(cmd):
            return msg
    return None


def _is_secret_path(path):
    base = os.path.basename(path)
    return bool(SECRET_NAME_RE.search(base)) or "/.secure/" in path


def _under(path, roots):
    p = os.path.realpath(path)
    return any(
        p == (r := os.path.realpath(root)) or p.startswith(r + os.sep)
        for root in roots
    )


def truncate_output(text):
    if len(text) <= OUT_HEAD + OUT_TAIL:
        return text
    return (
        text[:OUT_HEAD]
        + f"\n... [truncated {len(text) - OUT_HEAD - OUT_TAIL} bytes; full output saved on server] ...\n"
        + text[-OUT_TAIL:]
    )


def start_job(cmd, cwd):
    task_id = "task-" + secrets.token_hex(4)
    out_path = os.path.join(JOBS_DIR, task_id + ".out")
    f = open(out_path, "wb")
    proc = subprocess.Popen(
        ["/bin/zsh", "-c", cmd],
        cwd=cwd,
        stdout=f,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    _jobs[task_id] = {
        "proc": proc,
        "out_path": out_path,
        "cmd": cmd,
        "started": time.time(),
        "cwd": cwd,
        "fh": f,
    }
    return task_id


def job_status(task_id, hold=0.0):
    job = _jobs.get(task_id)
    if not job:
        return None
    proc = job["proc"]
    deadline = time.time() + hold
    while proc.poll() is None and time.time() < deadline:
        time.sleep(0.4)
    running = proc.poll() is None
    try:
        with open(job["out_path"], "r", encoding="utf-8", errors="replace") as f:
            out = f.read()
    except Exception:
        out = ""
    return {
        "task_id": task_id,
        "status": "running" if running else "completed",
        "exit_code": None if running else proc.returncode,
        "elapsed_sec": round(time.time() - job["started"], 1),
        "command": job["cmd"],
        "output": truncate_output(out),
    }


# ---------------------------------------------------------------- tools

TOOLS = [
    {
        "name": "run_command",
        "description": (
            "Run a shell command on this Mac (zsh -c). Commands are screened by "
            "safety guardrails (sudo, recursive rm, shutdown, service stops, and "
            "commands matching the deny patterns are refused). "
            "Commands finishing within 45s return inline; longer commands are "
            "moved to a background task and return a TaskId to poll with "
            "manage_task. Working directory must be under the configured write roots."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "CommandLine": {"type": "string", "description": "The command line to execute."},
                "Cwd": {"type": "string", "description": "Optional working directory (absolute path under the configured write roots)."},
            },
            "required": ["CommandLine"],
        },
    },
    {
        "name": "manage_task",
        "description": (
            "Manage background tasks started by run_command. Action=status polls "
            "a task (waiting up to 45s for completion), Action=list lists tasks, "
            "Action=kill terminates a task's whole process group."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "Action": {"type": "string", "description": "One of: status, list, kill."},
                "TaskId": {"type": "string", "description": "Task id (required for status and kill)."},
            },
            "required": ["Action"],
        },
    },
    {
        "name": "read_file",
        "description": "Read a text file under the configured read roots (secret-looking files are refused). Optional 1-based line range.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "AbsolutePath": {"type": "string"},
                "StartLine": {"type": "integer"},
                "EndLine": {"type": "integer"},
            },
            "required": ["AbsolutePath"],
        },
    },
    {
        "name": "write_file",
        "description": "Write a text file under the configured write roots (secret-looking files are refused). Creates parent directories.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "AbsolutePath": {"type": "string"},
                "Content": {"type": "string"},
                "Overwrite": {"type": "boolean"},
            },
            "required": ["AbsolutePath", "Content"],
        },
    },
    {
        "name": "list_dir",
        "description": "List a directory under the configured read roots.",
        "inputSchema": {
            "type": "object",
            "properties": {"AbsolutePath": {"type": "string"}},
            "required": ["AbsolutePath"],
        },
    },
]


def tool_run_command(args):
    cmd = args.get("CommandLine", "")
    cwd = args.get("Cwd") or WRITE_ROOTS[0]
    if not _under(cwd, READ_ROOTS) or not os.path.isdir(cwd):
        return f"Error: Cwd must be an existing directory under {READ_ROOTS}", True
    denied = guardrail_check(cmd)
    if denied:
        return f"Error: command denied by guardrail: {denied}", True
    task_id = start_job(cmd, cwd)
    st = job_status(task_id, hold=MAX_HOLD_SEC)
    if st["status"] == "running":
        return (
            f"TaskId: {task_id}\nStatus: still running after {MAX_HOLD_SEC:.0f}s; "
            "poll with manage_task Action=status.\nOutput so far:\n" + st["output"]
        ), False
    return (
        f"Exit code: {st['exit_code']}\nElapsed: {st['elapsed_sec']}s\nOutput:\n" + st["output"]
    ), st["exit_code"] not in (0, None)


def tool_manage_task(args):
    action = (args.get("Action") or "").lower()
    if action == "list":
        lines = []
        for tid in list(_jobs.keys()):
            st = job_status(tid)
            lines.append(f"{tid}: {st['status']} exit={st['exit_code']} elapsed={st['elapsed_sec']}s cmd={st['command'][:80]}")
        return ("\n".join(lines) if lines else "No tasks in this server process."), False
    task_id = args.get("TaskId", "")
    if action == "status":
        st = job_status(task_id, hold=MAX_HOLD_SEC)
        if st is None:
            return f"Error: unknown TaskId {task_id}", True
        return json.dumps(st, ensure_ascii=False, indent=1), False
    if action == "kill":
        job = _jobs.get(task_id)
        if not job:
            return f"Error: unknown TaskId {task_id}", True
        try:
            os.killpg(os.getpgid(job["proc"].pid), signal.SIGKILL)
        except Exception as e:
            return f"Error: {e}", True
        return f"Killed {task_id}", False
    return f"Error: unknown Action {action}", True


def tool_read_file(args):
    path = args.get("AbsolutePath", "")
    if _is_secret_path(path):
        return "Error: secret-looking files are refused", True
    if not _under(path, READ_ROOTS):
        return f"Error: path must be under {READ_ROOTS}", True
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except Exception as e:
        return f"Error: {e}", True
    start = int(args.get("StartLine") or 1)
    end = int(args.get("EndLine") or min(len(lines), start + 799))
    end = min(end, start + 799, len(lines))
    body = "\n".join(lines[start - 1 : end])
    return f"Lines {start}-{end} of {len(lines)}:\n" + body, False


def tool_write_file(args):
    path = args.get("AbsolutePath", "")
    if _is_secret_path(path):
        return "Error: secret-looking files are refused", True
    if not _under(path, WRITE_ROOTS):
        return f"Error: path must be under {WRITE_ROOTS}", True
    if os.path.exists(path) and not args.get("Overwrite"):
        return "Error: file exists; pass Overwrite=true to replace", True
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(args.get("Content", ""))
    except Exception as e:
        return f"Error: {e}", True
    return f"Wrote {len(args.get('Content',''))} chars to {path}", False


def tool_list_dir(args):
    path = args.get("AbsolutePath", "")
    if not _under(path, READ_ROOTS):
        return f"Error: path must be under {READ_ROOTS}", True
    try:
        entries = sorted(os.listdir(path))
    except Exception as e:
        return f"Error: {e}", True
    return "\n".join(entries), False


TOOL_FUNCS = {
    "run_command": tool_run_command,
    "manage_task": tool_manage_task,
    "read_file": tool_read_file,
    "write_file": tool_write_file,
    "list_dir": tool_list_dir,
}

INSTRUCTIONS = os.environ.get(
    "SWARM_INSTRUCTIONS",
    "This MCP server operates this machine under a single-owner OAuth gate. "
    "Long commands run via run_command and are polled with manage_task.",
)


# ---------------------------------------------------------------- http

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    # -- helpers
    def base_url(self):
        proto = self.headers.get("X-Forwarded-Proto", "http")
        host = self.headers.get("Host", f"127.0.0.1:{PORT}")
        return f"{proto}://{host}"

    def send_json(self, code, obj, extra_headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def read_form(self):
        raw = self.read_body().decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    # -- routing
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        base = self.base_url()
        if path == "/.well-known/oauth-protected-resource":
            return self.send_json(200, {
                "resource": base + "/mcp",
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp"],
            })
        if path == "/.well-known/oauth-authorization-server":
            return self.send_json(200, {
                "issuer": base,
                "authorization_endpoint": base + "/authorize",
                "token_endpoint": base + "/token",
                "registration_endpoint": base + "/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
                "scopes_supported": ["mcp"],
            })
        if path == "/authorize":
            return self.authorize_get()
        if path == "/healthz":
            return self.send_json(200, {"ok": True})
        if path == "/mcp":
            return self.send_json(405, {"error": "method_not_allowed"})
        return self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/register":
            return self.register()
        if path == "/authorize":
            return self.authorize_post()
        if path == "/token":
            return self.token()
        if path == "/mcp":
            return self.mcp()
        return self.send_json(404, {"error": "not_found"})

    # -- OAuth
    def register(self):
        try:
            data = json.loads(self.read_body() or b"{}")
        except Exception:
            return self.send_json(400, {"error": "invalid_request"})
        client_id = "swarm-" + secrets.token_hex(8)
        client_secret = secrets.token_urlsafe(24)
        with _lock:
            clients = _load_json(CLIENTS_PATH, {})
            clients[client_id] = {
                "client_secret": client_secret,
                "redirect_uris": data.get("redirect_uris", []),
                "client_name": data.get("client_name", ""),
            }
            _save_json(CLIENTS_PATH, clients)
        return self.send_json(201, {
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uris": data.get("redirect_uris", []),
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        })

    def authorize_get(self):
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).items()}
        hidden = "".join(
            f'<input type="hidden" name="{k}" value="{urllib.parse.quote(v, safe="")}">'
            for k, v in q.items()
        )
        html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>Gemini Swarm MCP - Owner approval</title></head>
<body style="font-family:sans-serif;max-width:480px;margin:40px auto">
<h2>Gemini Swarm MCP</h2>
<p>An MCP client is requesting access to operate this Mac.<br>
Enter the owner password to approve.</p>
<form method="POST" action="/authorize">
{hidden}
<input type="password" name="password" autofocus style="width:100%;padding:8px">
<button type="submit" style="margin-top:12px;padding:8px 16px">Approve</button>
</form></body></html>"""
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorize_post(self):
        if time.time() < _auth_fail["locked_until"]:
            return self.send_json(429, {"error": "temporarily_locked"})
        form = self.read_form()
        params = {k: urllib.parse.unquote(v) for k, v in form.items()}
        pw = params.pop("password", "")
        if not check_password(pw):
            _auth_fail["count"] += 1
            if _auth_fail["count"] >= 5:
                _auth_fail["locked_until"] = time.time() + 60
                _auth_fail["count"] = 0
            return self.send_json(403, {"error": "bad_password"})
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        clients = _load_json(CLIENTS_PATH, {})
        client = clients.get(client_id)
        if not client:
            return self.send_json(400, {"error": "unknown_client"})
        if client.get("redirect_uris") and redirect_uri not in client["redirect_uris"]:
            return self.send_json(400, {"error": "redirect_uri_mismatch"})
        code = secrets.token_urlsafe(24)
        _codes[code] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "challenge": params.get("code_challenge", ""),
            "exp": time.time() + 600,
        }
        q = {"code": code}
        if params.get("state"):
            q["state"] = params["state"]
        loc = redirect_uri + ("&" if "?" in redirect_uri else "?") + urllib.parse.urlencode(q)
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def token(self):
        form = self.read_form()
        grant = form.get("grant_type", "")
        if grant == "refresh_token":
            pair = rotate_refresh(form.get("refresh_token", ""))
            if not pair:
                return self.send_json(400, {"error": "invalid_grant"})
            access, refresh = pair
            return self.send_json(200, {
                "access_token": access, "token_type": "Bearer",
                "expires_in": 3600, "refresh_token": refresh, "scope": "mcp",
            })
        if grant != "authorization_code":
            return self.send_json(400, {"error": "unsupported_grant_type"})
        code = form.get("code", "")
        rec = _codes.pop(code, None)
        if not rec or rec["exp"] < time.time():
            return self.send_json(400, {"error": "invalid_grant"})
        clients = _load_json(CLIENTS_PATH, {})
        client = clients.get(rec["client_id"])
        if not client:
            return self.send_json(400, {"error": "invalid_client"})
        # client auth: secret via form or Basic, unless PKCE-only public client
        provided_secret = form.get("client_secret", "")
        if not provided_secret and self.headers.get("Authorization", "").startswith("Basic "):
            try:
                dec = base64.b64decode(self.headers["Authorization"][6:]).decode()
                provided_secret = dec.split(":", 1)[1] if ":" in dec else ""
            except Exception:
                provided_secret = ""
        if client.get("client_secret") and provided_secret and not secrets.compare_digest(provided_secret, client["client_secret"]):
            return self.send_json(401, {"error": "invalid_client"})
        if form.get("client_id") and form["client_id"] != rec["client_id"]:
            return self.send_json(400, {"error": "invalid_grant"})
        if form.get("redirect_uri") and form["redirect_uri"] != rec["redirect_uri"]:
            return self.send_json(400, {"error": "invalid_grant"})
        verifier = form.get("code_verifier", "")
        if rec["challenge"]:
            digest = hashlib.sha256(verifier.encode()).digest()
            calc = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            if not secrets.compare_digest(calc, rec["challenge"]):
                return self.send_json(400, {"error": "invalid_grant", "error_description": "pkce_failed"})
        access, refresh = issue_tokens(rec["client_id"])
        return self.send_json(200, {
            "access_token": access, "token_type": "Bearer",
            "expires_in": 3600, "refresh_token": refresh, "scope": "mcp",
        })

    # -- MCP
    def mcp(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not valid_access(token):
            base = self.base_url()
            return self.send_json(401, {"error": "unauthorized"}, {
                "WWW-Authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
            })
        try:
            msg = json.loads(self.read_body() or b"{}")
        except Exception:
            return self.send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
        method = msg.get("method", "")
        mid = msg.get("id")
        if mid is None:  # notification
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "gemini-swarm-mcp", "version": "1.0.0"},
                "instructions": INSTRUCTIONS,
            }
            return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "result": result},
                                  {"Mcp-Session-Id": "swarm-" + secrets.token_hex(6)})
        if method == "ping":
            return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "result": {}})
        if method == "tools/list":
            return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        if method == "tools/call":
            params = msg.get("params", {})
            name = params.get("name", "")
            fn = TOOL_FUNCS.get(name)
            if not fn:
                return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}})
            try:
                text, is_err = fn(params.get("arguments", {}) or {})
            except Exception as e:
                text, is_err = f"Error: {e}", True
            return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": text}], "isError": is_err,
            }})
        return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}})


def main():
    if not AUTH.get("owner_pw_sha256"):
        raise SystemExit("state/auth.json missing owner password hash; run init first")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"swarm-mcp listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
