"""Plain data types shared by the parsers, the auditor and the reports."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

PYPI = "PyPI"
NPM = "npm"

# Ordered from least to most severe. "unknown" is handled separately.
SEVERITIES = ("low", "medium", "high", "critical")
UNKNOWN = "unknown"

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+")
_CREDENTIALS = re.compile(r"(://)[^/@\s]+@")


class DepAuditError(Exception):
    """The audit could not be completed. Never treated as "no vulnerabilities"."""


def clean(text: object) -> str:
    """Make untrusted text safe to print: no control characters, no credentials.

    Manifests and advisories are written by other people. Without this, a crafted
    package name could send escape sequences to the terminal, and a private
    repository URL could leak its token into a CI log.
    """
    return _CREDENTIALS.sub(r"\1***@", _CONTROL.sub(" ", str(text))).strip()


def severity_rank(severity: str) -> int:
    """Rank a severity. Unknown ranks lowest so that it sorts last."""
    return SEVERITIES.index(severity) if severity in SEVERITIES else -1


@dataclass(frozen=True)
class Dependency:
    """One dependency as declared in a manifest."""

    name: str
    ecosystem: str
    source: str
    line: int = 1
    version: Optional[str] = None  # exact version, when the file states one
    spec: str = ""  # version range, when it does not
    dev: bool = False
    via: Tuple[str, ...] = ()  # the direct dependencies that pull this one in


@dataclass(frozen=True)
class Skipped:
    """A dependency that could not be checked, and why."""

    what: str
    reason: str
    source: str
    line: int = 1


@dataclass
class Vulnerability:
    """One security problem. Records that describe the same problem are merged."""

    id: str
    aliases: List[str]
    summary: str
    severity: str
    cvss: Optional[float]
    affected: str
    fixed: Optional[str]
    url: str
    malicious: bool = False

    @property
    def cves(self) -> List[str]:
        return [i for i in [self.id, *self.aliases] if i.startswith("CVE-")]

    @property
    def label(self) -> str:
        return self.cves[0] if self.cves else self.id


@dataclass
class Package:
    """One exact package version, everywhere it is used, and what is wrong with it."""

    name: str
    ecosystem: str
    version: str
    locations: List[Dependency] = field(default_factory=list)
    resolved_from: str = ""  # the range, if the version came from the registry
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    safe_version: Optional[str] = None
    unfixed: int = 0  # problems that remain even in safe_version
    breaking: bool = False  # the upgrade may contain breaking changes

    @property
    def severity(self) -> str:
        return max((v.severity for v in self.vulnerabilities), key=severity_rank, default=UNKNOWN)


@dataclass
class Result:
    files: List[str]
    packages: List[Package]
    skipped: List[Skipped]
    ignored: List[str] = field(default_factory=list)

    @property
    def vulnerable(self) -> List[Package]:
        found = [p for p in self.packages if p.vulnerabilities]
        return sorted(found, key=lambda p: (-severity_rank(p.severity), p.name, p.version))

    @property
    def vulnerability_count(self) -> int:
        return sum(len(p.vulnerabilities) for p in self.packages)

    def fails(self, threshold: str) -> bool:
        """True if a finding is at or above the threshold.

        A vulnerability with no published severity always counts: we cannot show
        that it is harmless.
        """
        if threshold == "none":
            return False
        limit = severity_rank(threshold)
        return any(
            v.severity == UNKNOWN or severity_rank(v.severity) >= limit
            for p in self.packages
            for v in p.vulnerabilities
        )
