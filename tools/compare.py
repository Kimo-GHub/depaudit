"""Compare DepAudit's findings with pip-audit or npm audit on the same file.

    python tools/compare.py examples/python-outdated/requirements.txt   (needs: pip install pip-audit)
    python tools/compare.py examples/node-outdated/package-lock.json    (needs: npm)

A finding matches when both tools name the same package and share an identifier.
pip-audit only accepts files in which every version is pinned.
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from packaging.utils import canonicalize_name


def run(command, folder):
    done = subprocess.run(command, cwd=folder, capture_output=True, text=True, encoding="utf-8")
    if not done.stdout.strip():
        sys.exit("%s failed:\n%s" % (command[0], done.stderr))
    return json.loads(done.stdout)


def depaudit(file):
    report = run([sys.executable, "-m", "depaudit", file.name, "-f", "json"], file.parent)
    return [(p["name"], {v["id"], *v["aliases"]}) for p in report["vulnerable"] for v in p["vulnerabilities"]]


def pip_audit(file):
    command = [sys.executable, "-m", "pip_audit", "-r", file.name, "--no-deps", "--disable-pip", "-f", "json"]
    report = run(command, file.parent)
    return [
        (canonicalize_name(d["name"]), {v["id"], *v["aliases"]})
        for d in report["dependencies"]
        for v in d.get("vulns", [])
    ]


def npm_audit(file):
    npm = shutil.which("npm") or sys.exit("npm is not installed")
    report = run([npm, "audit", "--json", "--package-lock-only"], file.parent)
    if "vulnerabilities" not in report:
        sys.exit("npm audit failed: %s" % report)
    found = {}
    for entry in report["vulnerabilities"].values():
        for item in entry["via"]:
            if isinstance(item, dict):
                identifier = re.search(r"GHSA(-\w{4}){3}", item["url"])[0]
                found[item["name"], identifier] = (item["name"], {identifier})
    return list(found.values())


def without(findings, others):
    return [f for f in findings if not any(f[0] == o[0] and f[1] & o[1] for o in others)]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    file = Path(sys.argv[1]).resolve()
    name, other = ("npm audit", npm_audit(file)) if file.suffix == ".json" else ("pip-audit", pip_audit(file))
    ours = depaudit(file)
    missed, extra = without(other, ours), without(ours, other)
    # npm audit lists an advisory once per package name, whatever the number of installed versions.
    print("DepAudit:  %d different vulnerabilities" % len({(n, min(ids)) for n, ids in ours}))
    print("%-10s %d advisories (some databases list the same vulnerability twice)" % (name + ":", len(other)))
    print("Found only by %s: %d" % (name, len(missed)))
    print("Found only by DepAudit: %d" % len(extra))
    for package, ids in missed + extra:
        print("  ", package, ", ".join(sorted(ids)))
    return 1 if missed or extra else 0


if __name__ == "__main__":
    sys.exit(main())
