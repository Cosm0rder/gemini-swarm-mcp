#!/usr/bin/env python3
"""Initialize the server state directory with an owner password.

Creates ../state/auth.json (relative to this file, or $SWARM_STATE_DIR)
containing a random salt and sha256(salt + password). The password itself
is never stored. Run once before starting the server:

    python3 init_state.py            # prompts for the password
    python3 init_state.py --password '...'   # non-interactive
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("SWARM_STATE_DIR", os.path.join(HERE, "..", "state"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--password", default="", help="owner password (default: prompt)")
    ap.add_argument("--force", action="store_true", help="overwrite existing auth.json")
    args = ap.parse_args()

    auth_path = os.path.join(STATE, "auth.json")
    if os.path.exists(auth_path) and not args.force:
        print(f"refusing to overwrite existing {auth_path} (use --force)", file=sys.stderr)
        return 1

    pw = args.password or getpass.getpass("Owner password: ")
    if not pw:
        print("empty password", file=sys.stderr)
        return 1

    salt = secrets.token_hex(16)
    digest = hashlib.sha256((salt + pw).encode()).hexdigest()
    os.makedirs(STATE, exist_ok=True)
    tmp = auth_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"salt": salt, "owner_pw_sha256": digest}, f)
    os.replace(tmp, auth_path)
    os.chmod(auth_path, 0o600)
    print(f"wrote {auth_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
