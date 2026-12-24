"""Published versions, from PyPI and the npm registry. Nothing is downloaded or installed."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from .http import Client
from .models import NPM
from .semver import Range, SemVer
from .versions import parse


class Registry:
    def __init__(self, client: Client):
        self.client = client
        self._cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]] = {}

    def _load(self, ecosystem: str, name: str) -> Optional[Dict[str, Any]]:
        key = (ecosystem, name)
        if key not in self._cache:
            if ecosystem == NPM:
                self._cache[key] = self.client.get(
                    "https://registry.npmjs.org/" + quote(name, safe="@"),
                    "application/vnd.npm.install-v1+json",
                )
            else:
                self._cache[key] = self.client.get(
                    "https://pypi.org/simple/%s/" % quote(name, safe=""),
                    "application/vnd.pypi.simple.v1+json",
                )
        return self._cache[key]

    def versions(self, ecosystem: str, name: str) -> List[str]:
        """Every version that can still be installed."""
        data = self._load(ecosystem, name) or {}
        if ecosystem == NPM:
            return list(data.get("versions") or {})
        # A yanked release stays listed, with every one of its files marked.
        available = set()
        for item in data.get("files") or []:
            if not item.get("yanked"):
                version = _version_of(item.get("filename", ""), name)
                if version:
                    available.add(version)
        result = []
        for text in data.get("versions") or []:
            try:
                if Version(text) in available:
                    result.append(text)
            except InvalidVersion:
                continue
        return result

    def resolve(self, ecosystem: str, name: str, spec: str) -> Optional[str]:
        """The version that a fresh install would pick for this range today."""
        versions = self.versions(ecosystem, name)
        if ecosystem == NPM:
            tags = (self._load(ecosystem, name) or {}).get("dist-tags") or {}
            if spec in tags:
                return tags[spec]
            wanted, latest = Range(spec), tags.get("latest")
            # npm prefers the "latest" tag when the range allows it.
            if latest and wanted.matches(SemVer(latest)):
                return latest
            return wanted.best(versions)
        candidates = {Version(v): v for v in versions}
        allowed = list(SpecifierSet(spec).filter(candidates))
        return candidates[max(allowed)] if allowed else None

    def at_least(self, ecosystem: str, name: str, minimum: str) -> Optional[str]:
        """The lowest published stable version that is not older than the minimum.

        npm releases that their authors marked as deprecated are a last resort.
        """
        low = parse(ecosystem, minimum)
        details = (self._load(ecosystem, name) or {}).get("versions") if ecosystem == NPM else {}
        found = []
        for text in self.versions(ecosystem, name):
            try:
                version = parse(ecosystem, text)
            except ValueError:
                continue
            stable = not version.is_prerelease or version == low
            if stable and version >= low:
                deprecated = bool((details or {}).get(text, {}).get("deprecated"))
                found.append((deprecated, version, text))
        return min(found, key=lambda item: item[:2])[2] if found else None


def _version_of(filename: str, name: str) -> Optional[Version]:
    """The version in a wheel or source archive name."""
    for suffix in (".whl", ".tar.gz", ".zip", ".tar.bz2", ".egg", ".tgz", ".tar.xz", ".exe", ".msi"):
        if filename.endswith(suffix):
            stem = filename[: -len(suffix)]
            break
    else:
        return None
    rest = stem[len(name) + 1 :]  # every spelling of a normalised name has its length
    if suffix in (".whl", ".egg", ".exe", ".msi"):
        rest = rest.split("-")[0]
        rest = rest.split(".win")[0].split(".linux")[0].split(".macosx")[0]
    try:
        return Version(rest)
    except InvalidVersion:
        return None
