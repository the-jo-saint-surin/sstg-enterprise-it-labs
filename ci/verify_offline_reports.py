#!/usr/bin/env python3
"""SSTG deterministic CLI report verifier; only public synthetic fixtures."""
from __future__ import annotations
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

@dataclass(frozen=True)
class ReportCheck:
    name: str
    directory: str
    args: tuple[str, ...]
    expected_status: int

CHECKS = (
    ReportCheck("endpoint", "endpoint-health-audit",
                ("endpoint_audit.py", "--input", "sample.json", "--as-of",
                 "2026-12-26T12:00:00Z", "--format", "json"), 1),
    ReportCheck("soc", "soc-alert-triage",
                ("soc_triage.py", "--input", "fixtures/signins.json", "fixtures/endpoint.csv",
                 "--config", "rules.json"), 0),
)

class VerificationError(Exception):
    """Only fixed messages and synthetic check labels; no raw reports."""

def canonical_json(raw):
    try:
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("report must be an object")
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        raise VerificationError("INVALID_JSON_REPORT") from None

def compare(check, actual_status, stdout, expected_text):
    if actual_status != check.expected_status:
        raise VerificationError(f"{check.name}: UNEXPECTED_EXIT_CODE ({actual_status})")
    a, e = canonical_json(stdout), canonical_json(expected_text)
    if a != e:
        raise VerificationError(f"{check.name}: REPORT_REGRESSION")
    return hashlib.sha256(a).hexdigest()

def verify(root):
    verified = []
    for check in CHECKS:
        directory = root / check.directory
        try:
            expected = (directory / "expected_report.json").read_text(encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", *check.args], cwd=directory,
                                    check=False, capture_output=True, text=True, timeout=20,
                                    env={**os.environ, "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"})
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            raise VerificationError(f"{check.name}: EXECUTION_OR_FIXTURE_ERROR") from None
        if result.stderr.strip():
            raise VerificationError(f"{check.name}: UNEXPECTED_DIAGNOSTIC_OUTPUT")
        digest = compare(check, result.returncode, result.stdout, expected)
        verified.append({"check": check.name, "exit": result.returncode, "sha256": digest})
    return verified

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                   help="Root of the public offline lab repository; default is this repo")
    args = p.parse_args(argv)
    try:
        verified = verify(args.root.resolve())
    except VerificationError as exc:
        print(f"SSTG offline verification FAILED: {exc}", file=sys.stderr)
        return 1
    for result in verified:
        print(f"{result['check']}: expected exit {result['exit']}; report SHA-256={result['sha256']}")
    print("SSTG OFFLINE REPORTS MATCH (synthetic fixtures only)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
