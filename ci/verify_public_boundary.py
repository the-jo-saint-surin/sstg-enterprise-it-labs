#!/usr/bin/env python3
"""Gate tracked paths only. No secret contents read; not a comprehensive secret scanner."""
from pathlib import PurePosixPath
import subprocess
import sys

PRIVATE_ROOTS = {"sstg-entra-readonly-integration", ".venv", "__pycache__"}
PRIVATE_NAMES = {"config.private.json", ".env", "credentials.json", "token.json", "token_cache.json", "id_rsa", "id_ed25519"}
PRIVATE_SUFFIXES = {".pem", ".pfx", ".p12", ".key", ".token", ".secret", ".jsonl"}

def is_forbidden(path):
    parts = PurePosixPath(path).parts
    if not parts:
        return False
    lower = {part.casefold() for part in parts}
    name = parts[-1].casefold()
    return bool(lower & PRIVATE_ROOTS or name in PRIVATE_NAMES
                or (name.startswith(".env.") and name != ".env.example")
                or PurePosixPath(name).suffix.casefold() in PRIVATE_SUFFIXES)

def main():
    try:
        result = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True, timeout=15)
        paths = [p.decode("utf-8", errors="strict") for p in result.stdout.split(b"\0") if p]
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, UnicodeError):
        print("SSTG public boundary: could not verify tracked paths.", file=sys.stderr)
        return 1
    if not paths:
        print("SSTG public boundary: no tracked files found; refusing empty check.", file=sys.stderr)
        return 1
    count = sum(is_forbidden(path) for path in paths)
    if count:
        # Do not echo a potentially sensitive filename or any file contents.
        print(f"SSTG public boundary: {count} prohibited tracked path(s); review the Git index locally.", file=sys.stderr)
        return 1
    print(f"SSTG public boundary: {len(paths)} tracked paths passed filename guard (not a secret scan).")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
