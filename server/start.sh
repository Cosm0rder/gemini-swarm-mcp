#!/bin/sh
# Start the swarm MCP server (binds 127.0.0.1:$SWARM_MCP_PORT, default 7676).
# Put a public endpoint in front of it yourself (e.g. Tailscale Funnel,
# Cloudflare Tunnel) if a cloud connector needs to reach it.
set -eu
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
exec "$PYTHON_BIN" mcp_server.py >> "${SWARM_LOG:-../state/server.log}" 2>&1
