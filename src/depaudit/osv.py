"""Client for the OSV.dev vulnerability database (https://google.github.io/osv.dev/api/)."""

from __future__ import annotations

import json
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import quote

from packaging.utils import canonicalize_name

from . import cvss
from .http import Client
from .models import PYPI, UNKNOWN, DepAuditError, Vulnerability, clean, severity_rank
from .versions import contains, describe, highest, intervals, parse

API = "https://api.osv.dev/v1"
Key = Tuple[str, str, str]  # ecosystem, name, version

_BATCH = 1000  # the most queries OSV accepts in one request
_LABELS = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


def default_cache() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    return Path(base or Path.home() / ".cache") / "depaudit"


class OSV:
    def __init__(self, client: Client, cache: Optional[Path] = None, workers: int = 10):
        self.client = client
        self.cache = cache
        self.workers = workers
        self._found: Dict[Key, List[Vulnerability]] = {}
        self._records: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def lookup(self, keys: Iterable[Key]) -> Dict[Key, List[Vulnerability]]:
        """The known vulnerabilities of each package version."""
        keys = list(dict.fromkeys(keys))
        ids = self._query([k for k in keys if k not in self._found])
        wanted = sorted({pair for pairs in ids.values() for pair in pairs} - set(self._records))
        with ThreadPoolExecutor(self.workers) as pool:
            for pair, record in zip(wanted, pool.map(self._record, wanted), strict=True):
                self._records[pair] = record
        for key, pairs in ids.items():
            self._found[key] = build(key, [self._records[pair] for pair in sorted(pairs)])
        return {key: self._found[key] for key in keys}

    def _query(self, keys: List[Key]) -> Dict[Key, Set[Tuple[str, str]]]:
        ids: Dict[Key, Set[Tuple[str, str]]] = {key: set() for key in keys}
        pending = [(key, "") for key in keys]
        while pending:
            batch, pending = pending[:_BATCH], pending[_BATCH:]
            queries = []
            for (ecosystem, name, version), token in batch:
                query: Dict[str, Any] = {
                    "package": {"ecosystem": ecosystem, "name": name},
                    "version": version,
                }
                if token:
                    query["page_token"] = token
                queries.append(query)
            answer = self.client.post(API + "/querybatch", {"queries": queries})
            results = answer.get("results") if isinstance(answer, dict) else None
            if not isinstance(results, list) or len(results) != len(batch):
                raise DepAuditError("OSV returned an unexpected answer")
            for (key, _), result in zip(batch, results, strict=True):
                result = result or {}
                for vulnerability in result.get("vulns") or []:
                    ids[key].add((vulnerability["id"], vulnerability.get("modified", "")))
                if result.get("next_page_token"):
                    pending.append((key, result["next_page_token"]))
        return ids

    def _record(self, pair: Tuple[str, str]) -> Dict[str, Any]:
        """One advisory. Cached until OSV reports a newer modification time."""
        identifier, modified = pair
        if not _SAFE_ID.match(identifier):
            raise DepAuditError("OSV returned an invalid identifier: %s" % clean(identifier))
        path = self.cache / (identifier.replace(":", "_") + ".json") if self.cache else None
        if path and modified:
            try:
                stored = json.loads(path.read_text("utf-8"))
                if stored["key"] == [identifier, modified]:
                    return stored["record"]
            except (OSError, ValueError, KeyError, TypeError):
                pass  # missing or damaged: download it again
        record = self.client.get("%s/vulns/%s" % (API, quote(identifier, safe="")))
        if not isinstance(record, dict):
            raise DepAuditError("OSV has no record for %s" % identifier)
        if path and modified:
            self._store(path, {"key": [identifier, modified], "record": record})
        return record

    @staticmethod
    def _store(path: Path, content: Dict[str, Any]) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handle, temporary = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(content, stream)
            os.replace(temporary, path)
        except OSError:
            pass  # the cache only saves time


def _severity(record: Dict[str, Any]) -> Tuple[str, Optional[float]]:
    """The publisher's rating if there is one, otherwise the CVSS v3 rating."""
    scores = [cvss.base_score(str(s.get("score", ""))) for s in record.get("severity") or []]
    score = max((s for s in scores if s is not None), default=None)
    label = _LABELS.get(str((record.get("database_specific") or {}).get("severity", "")).upper())
    return label or (cvss.rating(score) if score is not None else UNKNOWN), score


def _match(key: Key, record: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """The ranges of an advisory that contain this version, and the versions that fix them."""
    ecosystem, name, text = key
    version = parse(ecosystem, text)
    same = canonicalize_name if ecosystem == PYPI else str
    ranges: List[str] = []
    fixes: List[str] = []
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") != ecosystem or same(package.get("name", "")) != same(name):
            continue
        for item in affected.get("ranges") or []:
            if item.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            for interval in intervals(ecosystem, item.get("events") or []):
                if contains(interval, version):
                    ranges.append(describe(interval))
                    if interval[1] is not None and not interval[2]:
                        fixes.append(interval[3])
    return list(dict.fromkeys(ranges)), fixes


def build(key: Key, records: List[Dict[str, Any]]) -> List[Vulnerability]:
    """Turn advisories into vulnerabilities, merging those that share an identifier.

    OSV collects several databases, so one CVE often appears as a GitHub (GHSA) and
    a Python (PYSEC) advisory. Counting both would inflate the report.
    """
    groups: List[Tuple[Set[str], List[Dict[str, Any]]]] = []
    for record in records:
        if record.get("withdrawn"):
            continue
        names = {record["id"], *(record.get("aliases") or [])}
        members = [record]
        for group in [g for g in groups if g[0] & names]:
            groups.remove(group)
            names |= group[0]
            members = group[1] + members
        groups.append((names, members))

    result = []
    for names, members in groups:
        # GitHub advisories are reviewed and carry a severity, so they go first.
        members.sort(key=lambda r: (not r["id"].startswith("GHSA-"), r["id"]))
        main = members[0]
        matches = [_match(key, record) for record in members]
        rated = [_severity(record) for record in members]
        malicious = any(record["id"].startswith("MAL-") for record in members)
        severity = max((label for label, _ in rated), key=severity_rank)
        text = next((r["summary"] for r in members if r.get("summary")), "")
        if not text:
            details = str(main.get("details") or "No description").strip()
            text = details.splitlines()[0]
        result.append(
            Vulnerability(
                id=main["id"],
                aliases=sorted(names - {main["id"]}),
                summary=clean(text),
                severity="critical" if malicious else severity,
                cvss=max((s for _, s in rated if s is not None), default=None),
                affected=next((" or ".join(m[0]) for m in matches if m[0]), "this version"),
                fixed=highest(key[0], [fix for m in matches for fix in m[1]]),
                url="https://osv.dev/vulnerability/" + quote(main["id"], safe=""),
                malicious=malicious,
            )
        )
    return sorted(result, key=lambda v: (-severity_rank(v.severity), v.label))
