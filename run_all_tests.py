"""Run each independent synthetic lab's test suite, without external dependencies."""
import subprocess, sys, os
from pathlib import Path
root=Path(__file__).resolve().parent
suites=[
 ("identity-lifecycle",["-m","unittest","discover","-v"]),
 ("endpoint-health-audit",["-m","unittest","-v"]),
 ("soc-alert-triage",["-m","unittest","-v","tests"]),
 ("identity-governance-review",["-m","unittest","discover","-v"]),
 ("sso-mfa-troubleshooting",["-m","unittest","discover","-v"]),
 ("entitlement-governance",["-m","unittest","discover","-v"])
]
failures=[]
for folder,args in suites:
 print(f"\n== {folder} ==",flush=True)
 outcome=subprocess.run([sys.executable,*args],cwd=root/folder,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
 if outcome.returncode:failures.append(folder)
print("\n"+("FAILED: "+", ".join(failures) if failures else "All six lab suites passed."))
raise SystemExit(bool(failures))
