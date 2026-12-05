# gemini-swarm-mcp

A guarded command-execution MCP server over Streamable HTTP, built so that
cloud LLM connectors — in particular Google Gemini Web custom connectors and
their Task subagents — can operate your own machine under a single-owner
OAuth 2.1 gate.

Pure Python 3 standard library. No dependencies.

## Why

Gemini Web custom connectors speak MCP over HTTPS and require OAuth 2.1 with
Dynamic Client Registration + PKCE. This server implements exactly that,
plus the safety rails you want before letting a cloud model run shell
commands on your machine:

- **OAuth 2.1** authorization-code flow with PKCE (S256) and DCR.
  Single owner password approval page. Refresh tokens rotate with a 300 s
  grace window for the previous token, so parallel subagents do not kick
  each other out.
- **Guardrails**: dangerous command patterns are denied before execution
  (sudo, recursive rm, shutdown/reboot, disk erase, service stop/unload,
  pkill/killall, secret files). Add your own patterns with `SWARM_DENY_FILE`.
- **File tools scoped to configured roots**; secret-looking files
  (API keys, tokens, passwords, cookies, `.env`, credentials) are never
  readable or writable through the tools.
- **Timeout-shaped execution**: Gemini-side RPCs time out at ~60 s, so
  `run_command` holds at most 45 s and then transparently becomes a
  background task that `manage_task` can poll (each poll also holds ≤45 s).

Tools: `run_command`, `manage_task`, `read_file`, `write_file`, `list_dir`.
Tool schemas use only the strict JSON Schema subset Gemini Web accepts
(no `$schema` / `additionalProperties` / `$defs` / `const`, no >32-bit
integer bounds). MCP protocol version 2025-11-25.

## Setup

```sh
cd server
python3 init_state.py          # creates ../state/auth.json (salted hash only)
./start.sh                     # binds 127.0.0.1:7676
```

The server binds loopback only. To let a cloud connector reach it, put a
public HTTPS endpoint in front (e.g. Tailscale Funnel or Cloudflare Tunnel)
and register that URL in Gemini: **Customize → Connectors → + Custom**
(leave Client ID / Secret empty; DCR handles registration). Approving the
connection asks for the owner password you set above.

> Note: Google rolls Custom Apps out gradually and documents requirements
> such as a personal account, English UI, and Keep Activity enabled. If the
> menu does not appear for your account, the server still works with any
> other MCP-over-HTTP client that supports OAuth 2.1 DCR.

## Configuration

| Environment variable | Default | Purpose |
|---|---|---|
| `SWARM_MCP_PORT` | `7676` | Listen port (loopback) |
| `SWARM_STATE_DIR` | `../state` next to the server | auth/clients/tokens/jobs storage — **never commit this** |
| `SWARM_READ_ROOTS` | `$HOME` | `os.pathsep`-separated roots for `read_file` / `list_dir` |
| `SWARM_WRITE_ROOTS` | `../work` next to the server | Roots for `write_file` and the default command cwd |
| `SWARM_DENY_FILE` | *(unset)* | JSON file with extra `[pattern, message]` deny rules |
| `SWARM_INSTRUCTIONS` | generic text | Server instructions string returned to clients |

## Testing

```sh
python3 server/smoke_e2e.py
```

Spins up an isolated instance (temporary state dir, test port) and exercises
the full flow: OAuth discovery → DCR → PKCE approval → token exchange →
MCP initialize / tools/list → a real `run_command` → a guardrail denial.

## Security notes

- State files (`state/`) contain live OAuth tokens. They are chmod 600 and
  must never leave the machine or enter a repository (see `.gitignore`).
- The deny list is a seatbelt, not a sandbox. Run the server as a user whose
  privileges you are comfortable delegating, and review commands in
  `state/jobs/` if you need an audit trail.

## License

MIT — see [LICENSE](LICENSE).
