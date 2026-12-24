"""Read dependencies from Python and Node manifests.

Manifests are untrusted input: they are only parsed, never executed, and no
package is ever installed or downloaded.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .models import NPM, PYPI, DepAuditError, Dependency, Skipped, clean
from .versions import is_exact

Parsed = Tuple[List[Dependency], List[Skipped]]

LOCKFILES = ("npm-shrinkwrap.json", "package-lock.json")
_NOT_REGISTRY = re.compile(r"^(git|github|gitlab|bitbucket|file|link|workspace|portal|patch|https?)[:+]|^\.|/")
_NPM_NAME = re.compile(r"^(@[^/@\s]+/)?[^/@\s]+$")


def discover(directory: Path) -> List[Path]:
    """The manifests directly inside a directory. A lockfile wins over package.json."""
    found = sorted(p for p in directory.glob("*requirements*.txt") if p.is_file())
    for name in (*LOCKFILES, "package.json"):
        if (directory / name).is_file():
            found.append(directory / name)
            break
    return found


def parse(path: Path) -> Parsed:
    """Parse one manifest, choosing the parser from the file name."""
    if path.name in LOCKFILES or path.name.endswith("-lock.json"):
        return _parse_lockfile(path)
    if path.suffix == ".json":
        return _parse_package_json(path)
    if path.suffix in (".txt", ".in"):
        return parse_requirements(path)
    raise DepAuditError("%s: unsupported file. Use requirements.txt, package.json or package-lock.json" % clean(path))


def _read(path: Path) -> str:
    try:
        data = path.read_bytes()
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # "pip freeze > file" in PowerShell
            return data.decode("utf-16")
        return data.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise DepAuditError("cannot read %s: %s" % (clean(path), clean(error))) from None


# --- Python -----------------------------------------------------------------


def _logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join lines that end in a backslash and drop comments, as pip does."""
    result: List[Tuple[int, str]] = []
    buffer, start = "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        start = start or number
        if raw.endswith("\\") and not raw.lstrip().startswith("#"):
            buffer += raw[:-1] + " "
            continue
        line = re.sub(r"(^|\s+)#.*$", "", buffer + raw).strip()
        if line:
            result.append((start, line))
        buffer, start = "", 0
    if buffer.strip():
        result.append((start, buffer.strip()))
    return result


def parse_requirements(path: Path, root: Optional[Path] = None, seen: Optional[Set[Path]] = None) -> Parsed:
    """Parse a requirements file and the files it includes with -r."""
    path = path.resolve()
    root = (root or path.parent).resolve()
    seen = seen if seen is not None else set()
    seen.add(path)
    source = str(path)
    dependencies: List[Dependency] = []
    skipped: List[Skipped] = []

    for number, line in _logical_lines(_read(path)):
        include = re.match(r"^(?:-r|--requirement)(?:\s+|=|(?=\S))(.+)$", line)
        if include:
            target = (path.parent / include.group(1).strip().strip("\"'")).resolve()
            if target in seen:
                continue
            # Following "-r /etc/passwd" would print the file in the report, which
            # matters when a CI job audits a pull request from a stranger.
            if not any(target.is_relative_to(base) for base in (root, Path.cwd().resolve())):
                skipped.append(Skipped(clean(line), "includes a file outside the project", source, number))
                continue
            inner = parse_requirements(target, root, seen)
            dependencies += inner[0]
            skipped += inner[1]
            continue
        if re.match(r"^(-e|--editable)\b", line):
            skipped.append(Skipped(clean(line), "editable install, not a published version", source, number))
            continue
        if line.startswith("-"):
            continue  # options such as --index-url; -c constraints install nothing
        text = re.split(r"\s+--(?:hash|config-settings|global-option|install-option)\b", line)[0].strip()
        try:
            requirement = Requirement(text)
        except InvalidRequirement:
            local = re.match(r"^(\.|/|\w+:|git\+)|\.(whl|zip|tar\.gz)$", text)
            reason = "local path or URL, not a published version" if local else "cannot be parsed"
            skipped.append(Skipped(clean(text), reason, source, number))
            continue
        if requirement.url:
            skipped.append(Skipped(clean(text), "installed from a URL", source, number))
            continue
        # Markers such as python_version < "3" are ignored on purpose: the project
        # may run on another platform than the one that runs the audit.
        specifiers = list(requirement.specifier)
        exact = next(
            (s.version for s in specifiers if s.operator in ("==", "===") and is_exact(PYPI, s.version)),
            None,
        )
        dependencies.append(
            Dependency(
                name=canonicalize_name(requirement.name),
                ecosystem=PYPI,
                source=source,
                line=number,
                version=exact,
                spec="" if exact else str(requirement.specifier),
            )
        )
    return dependencies, skipped


# --- Node -------------------------------------------------------------------


def _load_json(path: Path) -> Tuple[str, Dict[str, Any]]:
    text = _read(path)
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise DepAuditError("%s is not valid JSON: %s" % (clean(path), clean(error))) from None
    if not isinstance(data, dict):
        raise DepAuditError("%s does not contain a JSON object" % clean(path))
    return text, data


def _table(data: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _line_numbers(text: str) -> Dict[str, int]:
    """The first line on which each JSON key appears."""
    lines: Dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r'^\s*"((?:[^"\\]|\\.)*)"\s*:', line)
        if match:
            lines.setdefault(match.group(1), number)
    return lines


def _parse_package_json(path: Path) -> Parsed:
    text, data = _load_json(path)
    lines = _line_numbers(text)
    source = str(path.resolve())
    dependencies: List[Dependency] = []
    skipped: List[Skipped] = []
    seen: Set[str] = set()
    for key in ("dependencies", "optionalDependencies", "devDependencies"):
        for name, spec in _table(data, key).items():
            if name in seen:
                continue
            seen.add(name)
            line = lines.get(name, 1)
            spec = str(spec).strip()
            if spec.startswith("npm:"):  # "alias": "npm:real-name@^1.0.0"
                name, _, spec = spec[4:].rpartition("@") if "@" in spec[5:] else (spec[4:], "", "")
            if _NOT_REGISTRY.search(spec) or not _NPM_NAME.match(name):
                skipped.append(Skipped(clean("%s@%s" % (name, spec)), "not from the npm registry", source, line))
                continue
            exact = spec.lstrip("=v ") if is_exact(NPM, spec) else None
            dependencies.append(
                Dependency(name, NPM, source, line, exact, "" if exact else spec, key == "devDependencies")
            )
    return dependencies, skipped


def _origins(packages: Dict[str, Any]) -> Dict[str, Tuple[str, ...]]:
    """For each indirect package in a lockfile, the direct dependencies that need it."""

    def needs(key: str, *kinds: str) -> List[str]:
        entry = packages.get(key)
        return [n for kind in kinds for n in _table(entry, kind)] if isinstance(entry, dict) else []

    def locate(key: str, name: str) -> Optional[str]:
        """Find a package the way Node does: nearest node_modules first, then upwards."""
        while True:
            candidate = (key + "/" if key else "") + "node_modules/" + name
            if candidate in packages:
                return candidate
            if not key:
                return None
            key = key.rpartition("node_modules/")[0].rstrip("/")

    # Workspaces are part of the project, so what they ask for is direct as well.
    kinds = ("dependencies", "optionalDependencies", "peerDependencies")
    direct: Dict[str, str] = {}
    for project in (k for k in packages if "node_modules/" not in k):
        for name in needs(project, "devDependencies", *kinds):
            place = locate(project, name)
            if place:
                direct[place] = name

    origins: Dict[str, Set[str]] = {}
    for start, root in direct.items():
        stack, seen = [start], {start}
        while stack:
            key = stack.pop()
            for name in needs(key, *kinds):
                place = locate(key, name)
                if place and place not in seen:
                    seen.add(place)
                    stack.append(place)
                    origins.setdefault(place, set()).add(root)
    return {key: tuple(sorted(names)) for key, names in origins.items() if key not in direct}


def _parse_lockfile(path: Path) -> Parsed:
    """Parse package-lock.json, versions 1, 2 and 3. It lists transitive packages too."""
    text, data = _load_json(path)
    lines = _line_numbers(text)
    source = str(path.resolve())
    dependencies: List[Dependency] = []
    skipped: List[Skipped] = []

    packages = data.get("packages")
    via = _origins(packages) if isinstance(packages, dict) else {}

    def add(name: str, key: str, entry: Dict[str, Any], dev: bool) -> None:
        version, line = str(entry.get("version", "")), lines.get(key, 1)
        resolved = str(entry.get("resolved", ""))
        if version.startswith("npm:"):  # an alias in a version 1 lockfile
            name, _, version = version[4:].rpartition("@")
        if resolved.startswith(("git", "file:")) or not is_exact(NPM, version):
            skipped.append(
                Skipped(clean("%s@%s" % (name, version or resolved)), "not from the npm registry", source, line)
            )
            return
        dependencies.append(Dependency(name, NPM, source, line, version, "", dev, via.get(key, ())))

    if isinstance(packages, dict):
        for key, entry in packages.items():
            # "" is the project itself; a key without node_modules is a workspace.
            if "node_modules/" not in key or not isinstance(entry, dict) or entry.get("link"):
                continue
            name = str(entry.get("name") or key.rsplit("node_modules/", 1)[1])
            add(name, key, entry, bool(entry.get("dev") or entry.get("devOptional")))
    elif isinstance(data.get("dependencies"), dict) or "lockfileVersion" in data:
        stack = [_table(data, "dependencies")]
        while stack:
            for name, entry in stack.pop().items():
                if isinstance(entry, dict):
                    add(name, name, entry, bool(entry.get("dev")))
                    stack.append(_table(entry, "dependencies"))
    else:
        raise DepAuditError("%s is not an npm lockfile" % clean(path))
    return dependencies, skipped
