"""Reports: text for people, JSON for scripts, Markdown and SARIF for GitHub."""

from __future__ import annotations

import json
import os
import re
import textwrap
from collections import Counter
from typing import Any, Dict, List

from . import __version__
from .models import SEVERITIES, UNKNOWN, Package, Result, Vulnerability, clean

_ORDER = (*reversed(SEVERITIES), UNKNOWN)
_COLOURS = {"critical": "1;97;41", "high": "1;31", "medium": "33", "low": "36", UNKNOWN: "35"}


def _relative(path: str) -> str:
    try:
        relative = os.path.relpath(path)
    except ValueError:  # another drive on Windows
        relative = path
    return clean(path if relative.startswith("..") else relative).replace("\\", "/")


def _places(package: Package) -> List[str]:
    return list(dict.fromkeys("%s:%d" % (_relative(d.source), d.line) for d in package.locations))


def _parents(package: Package) -> List[str]:
    """The direct dependencies to upgrade, when this package is only an indirect one."""
    if any(not d.via for d in package.locations):
        return []
    return [clean(name) for name in sorted({name for d in package.locations for name in d.via})]


def _advice(package: Package) -> str:
    if any(v.malicious for v in package.vulnerabilities):
        return "Remove this package: it is reported as malicious."
    if not package.safe_version:
        return "No fixed version has been published. Consider replacing this package."
    text = "Upgrade to %s" % clean(package.safe_version)
    if package.unfixed:
        text += " (%d known problem%s left, with no fix yet)" % (package.unfixed, _s(package.unfixed))
    else:
        text += " (no known vulnerabilities)"
    return text + (". This may contain breaking changes." if package.breaking else ".")


def _s(count: int) -> str:
    return "" if count == 1 else "s"


def _counts(result: Result) -> str:
    counts = Counter(v.severity for p in result.packages for v in p.vulnerabilities)
    return ", ".join("%d %s" % (counts[s], s) for s in _ORDER if counts[s])


def _summary(result: Result) -> str:
    total, packages = result.vulnerability_count, len(result.vulnerable)
    checked = "%d package version%s checked" % (len(result.packages), _s(len(result.packages)))
    if not total:
        return "%s, no known vulnerabilities found." % checked
    return "%s, %d vulnerabilit%s in %d package%s (%s)." % (
        checked,
        total,
        "y" if total == 1 else "ies",
        packages,
        _s(packages),
        _counts(result),
    )


def text(result: Result, colour: bool = False, width: int = 100) -> str:
    def paint(value: str, code: str) -> str:
        return "\x1b[%sm%s\x1b[0m" % (code, value) if colour else value

    lines: List[str] = []
    for package in result.vulnerable:
        lines.append(paint("%s %s" % (clean(package.name), clean(package.version)), "1") + "  [%s]" % package.ecosystem)
        places = _places(package)
        where = ", ".join(places[:3]) + (" and %d more" % (len(places) - 3) if len(places) > 3 else "")
        if package.resolved_from:
            where += '  (newest version allowed by "%s")' % clean(package.resolved_from)
        lines.append(paint("  " + where, "2"))
        parents = _parents(package)
        if parents:
            lines.append(paint("  required by " + ", ".join(parents), "2"))
        id_width = max(len(v.label) for v in package.vulnerabilities)
        for v in package.vulnerabilities:
            fixed = "fixed in " + clean(v.fixed) if v.fixed else "no fix"
            head = "  %s  %s  " % (v.severity.upper().ljust(8), v.label.ljust(id_width))
            body = "%s [%s; affects %s]" % (v.summary, fixed, v.affected)
            wrapped = textwrap.wrap(body, max(40, width - len(head))) or [""]
            lines.append(
                head.replace(v.severity.upper(), paint(v.severity.upper(), _COLOURS[v.severity]), 1) + wrapped[0]
            )
            lines += [" " * len(head) + part for part in wrapped[1:]]
        lines.append(paint("  -> " + _advice(package), "32" if package.safe_version else "33"))
        lines.append("")
    if result.skipped:
        lines.append(paint("Not checked:", "1"))
        for item in result.skipped:
            lines.append("  %s  (%s:%d, %s)" % (item.what, _relative(item.source), item.line, item.reason))
        lines.append("")
    if result.ignored:
        lines += ["Ignored on request: " + ", ".join(clean(i) for i in result.ignored), ""]
    lines.append(paint(_summary(result), "1;32" if not result.vulnerability_count else "1"))
    return "\n".join(lines) + "\n"


def as_dict(result: Result) -> Dict[str, Any]:
    def vulnerability(v: Vulnerability) -> Dict[str, Any]:
        return {
            "id": v.id,
            "aliases": v.aliases,
            "cves": v.cves,
            "severity": v.severity,
            "cvss_score": v.cvss,
            "summary": v.summary,
            "affected_range": v.affected,
            "fixed_version": v.fixed,
            "malicious": v.malicious,
            "url": v.url,
        }

    return {
        "tool": {"name": "depaudit", "version": __version__},
        "files": [_relative(f) for f in result.files],
        "summary": {
            "packages_checked": len(result.packages),
            "vulnerable_packages": len(result.vulnerable),
            "vulnerabilities": result.vulnerability_count,
            "by_severity": {
                s: sum(v.severity == s for p in result.packages for v in p.vulnerabilities) for s in _ORDER
            },
            "not_checked": len(result.skipped),
        },
        "vulnerable": [
            {
                "name": p.name,
                "ecosystem": p.ecosystem,
                "version": p.version,
                "resolved_from": p.resolved_from or None,
                "severity": p.severity,
                "safe_version": p.safe_version,
                "required_by": _parents(p),
                "remaining_after_upgrade": p.unfixed,
                "breaking_upgrade": p.breaking,
                "locations": [{"file": _relative(d.source), "line": d.line, "dev": d.dev} for d in p.locations],
                "vulnerabilities": [vulnerability(v) for v in p.vulnerabilities],
            }
            for p in result.vulnerable
        ],
        "not_checked": [
            {"dependency": s.what, "reason": s.reason, "file": _relative(s.source), "line": s.line}
            for s in result.skipped
        ],
        "ignored": result.ignored,
    }


def to_json(result: Result) -> str:
    return json.dumps(as_dict(result), indent=2) + "\n"


def markdown(result: Result) -> str:
    def cell(value: object) -> str:
        return re.sub(r"([\\`*_\[\]<>|#@])", r"\\\1", clean(value))

    lines = ["## DepAudit", "", _summary(result), ""]
    if result.vulnerable:
        lines += ["| Package | Severity | Vulnerabilities | Advice |", "| --- | --- | --- | --- |"]
        for p in result.vulnerable:
            links = ", ".join("[%s](%s)" % (cell(v.label), v.url) for v in p.vulnerabilities)
            lines.append(
                "| %s %s | %s | %s | %s |" % (cell(p.name), cell(p.version), p.severity, links, cell(_advice(p)))
            )
        lines.append("")
    if result.skipped:
        lines += ["Not checked:", ""]
        lines += ["- %s (%s)" % (cell(s.what), cell(s.reason)) for s in result.skipped] + [""]
    return "\n".join(lines)


def sarif(result: Result) -> str:
    """SARIF 2.1.0, which GitHub shows in the Security tab of a repository."""
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", UNKNOWN: "warning"}
    default_scores = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0, UNKNOWN: 5.0}
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for p in result.vulnerable:
        for v in p.vulnerabilities:
            rules.setdefault(
                v.id,
                {
                    "id": v.id,
                    "shortDescription": {"text": v.summary},
                    "helpUri": v.url,
                    "properties": {
                        "security-severity": str(v.cvss or default_scores[v.severity]),
                        "tags": ["security", *v.cves],
                    },
                },
            )
            results.append(
                {
                    "ruleId": v.id,
                    "level": levels[v.severity],
                    "message": {
                        "text": "%s %s: %s (%s). %s" % (clean(p.name), clean(p.version), v.summary, v.label, _advice(p))
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": _relative(d.source)},
                                "region": {"startLine": d.line},
                            }
                        }
                        for d in p.locations[:1]
                    ],
                }
            )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "depaudit", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"
