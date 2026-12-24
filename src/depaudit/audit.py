"""The audit itself: read manifests, find exact versions, look them up, plan upgrades."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import manifests
from .models import DepAuditError, Dependency, Package, Result, Skipped, clean
from .osv import OSV, Key
from .registry import Registry
from .versions import highest, is_breaking, parse


def find_files(paths: Iterable[Path]) -> List[Path]:
    files: List[Path] = []
    for path in paths:
        if path.is_dir():
            found = manifests.discover(path)
            if not found:
                raise DepAuditError("no requirements.txt, package.json or package-lock.json in %s" % clean(path))
            files += found
        elif path.exists():
            files.append(path)
        else:
            raise DepAuditError("no such file or directory: %s" % clean(path))
    return list(dict.fromkeys(f.resolve() for f in files))


def audit(
    paths: Sequence[Path],
    osv: OSV,
    registry: Registry,
    include_dev: bool = True,
    ignore: Iterable[str] = (),
    resolve: bool = True,
) -> Result:
    files = find_files(paths)
    dependencies: List[Dependency] = []
    skipped: List[Skipped] = []
    for file in files:
        parsed = manifests.parse(file)
        dependencies += parsed[0]
        skipped += parsed[1]
    # requirements-dev.txt often includes requirements.txt: count each line once.
    dependencies = [d for d in dict.fromkeys(dependencies) if include_dev or not d.dev]
    skipped = list(dict.fromkeys(skipped))

    packages, unresolved = _exact(dependencies, registry, resolve)
    skipped += unresolved

    found = osv.lookup(packages)
    wanted = {identifier.upper() for identifier in ignore}
    used = set()
    for key, package in packages.items():
        for vulnerability in found[key]:
            hits = wanted & {i.upper() for i in (vulnerability.id, *vulnerability.aliases)}
            used |= hits
            if not hits:
                package.vulnerabilities.append(vulnerability)

    _plan_upgrades([p for p in packages.values() if p.vulnerabilities], osv, registry)
    return Result([str(f) for f in files], list(packages.values()), skipped, sorted(used))


def _exact(
    dependencies: List[Dependency], registry: Registry, resolve: bool
) -> Tuple[Dict[Key, Package], List[Skipped]]:
    """Give every dependency an exact version, asking the registry about ranges."""
    ranges = list(dict.fromkeys((d.ecosystem, d.name, d.spec) for d in dependencies if not d.version))
    resolved: Dict[Tuple[str, str, str], Optional[str]] = {}

    def pick(item: Tuple[str, str, str]) -> Optional[str]:
        try:
            return registry.resolve(*item)
        except ValueError:
            return None  # a range that npm itself would treat as an unknown tag

    if resolve and ranges:
        with ThreadPoolExecutor(8) as pool:
            resolved = dict(zip(ranges, pool.map(pick, ranges), strict=True))

    packages: Dict[Key, Package] = {}
    skipped: List[Skipped] = []
    for d in dependencies:
        version = d.version or resolved.get((d.ecosystem, d.name, d.spec))
        if not version:
            reason = "no published version matches" if resolve else "not pinned to an exact version"
            skipped.append(Skipped(clean("%s %s" % (d.name, d.spec)), reason, d.source, d.line))
            continue
        key = (d.ecosystem, d.name, version)
        package = packages.setdefault(key, Package(d.name, d.ecosystem, version))
        package.locations.append(d)
        if not d.version:
            package.resolved_from = d.spec or "any version"
    return packages, skipped


def _plan_upgrades(packages: List[Package], osv: OSV, registry: Registry) -> None:
    """Find the lowest version of each package with no known vulnerability.

    The highest "fixed in" value is not enough, because that version may have
    problems of its own. So each candidate is looked up again, until one is clean.
    All packages advance together, which keeps the number of requests small.
    """
    current = {id(p): p.version for p in packages}
    problems = {id(p): p.vulnerabilities for p in packages}
    active = [p for p in packages if not any(v.malicious for v in p.vulnerabilities)]

    while active:
        targets = {}
        for p in active:
            target = highest(p.ecosystem, [v.fixed for v in problems[id(p)]])
            if target and parse(p.ecosystem, target) > parse(p.ecosystem, current[id(p)]):
                targets[id(p)] = target
        active = [p for p in active if id(p) in targets]
        if not active:
            break
        questions = [(p.ecosystem, p.name, targets[id(p)]) for p in active]
        with ThreadPoolExecutor(8) as pool:
            published = list(pool.map(lambda question: registry.at_least(*question), questions))
        candidates = [(p, version) for p, version in zip(active, published, strict=True) if version]
        found = osv.lookup((p.ecosystem, p.name, version) for p, version in candidates)
        for p, version in candidates:
            current[id(p)] = version
            problems[id(p)] = found[(p.ecosystem, p.name, version)]
        active = [p for p, _ in candidates if problems[id(p)]]

    for p in packages:
        version = current[id(p)]
        if version != p.version:
            p.safe_version = version
            p.unfixed = len(problems[id(p)])
            p.breaking = is_breaking(p.ecosystem, p.version, version)
        else:
            p.unfixed = len(p.vulnerabilities)
