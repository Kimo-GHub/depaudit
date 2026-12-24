"""One interface over Python (PEP 440) and npm (semver) versions."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from packaging.version import InvalidVersion, Version

from .models import NPM
from .semver import SemVer


def parse(ecosystem: str, text: str) -> Any:
    """Parse a version, or raise ValueError."""
    if ecosystem == NPM:
        return SemVer(text)
    try:
        return Version(text)
    except InvalidVersion as error:
        raise ValueError(str(error)) from None


def is_exact(ecosystem: str, text: str) -> bool:
    try:
        parse(ecosystem, text)
    except ValueError:
        return False
    return True


def intervals(ecosystem: str, events: Iterable[Dict[str, str]]) -> List[Tuple[Any, Any, bool, str]]:
    """Read OSV range events as (start, end, end_is_vulnerable, end_text) intervals.

    start None means "from the first version"; end None means "no fix published".
    """
    points = []
    for event in events:
        for kind, text in event.items():
            if kind == "introduced" and text == "0":
                points.append((None, 0, kind, text))
            elif kind in ("introduced", "fixed", "last_affected"):
                try:
                    points.append((parse(ecosystem, text), 1, kind, text))
                except ValueError:
                    continue
    first = [p for p in points if p[0] is None]
    rest = sorted((p for p in points if p[0] is not None), key=lambda p: (p[0], p[2] == "introduced"))

    result: List[Tuple[Any, Any, bool, str]] = []
    is_open, start = False, None
    for version, _, kind, text in first + rest:
        if kind == "introduced":
            if not is_open:
                is_open, start = True, version
        elif is_open:
            result.append((start, version, kind == "last_affected", text))
            is_open = False
    if is_open:
        result.append((start, None, True, ""))
    return result


def contains(interval: Tuple[Any, Any, bool, str], version: Any) -> bool:
    start, end, inclusive, _ = interval
    if start is not None and version < start:
        return False
    return end is None or version < end or (inclusive and version == end)


def describe(interval: Tuple[Any, Any, bool, str]) -> str:
    start, end, inclusive, _ = interval
    parts = [] if start is None else [">=%s" % start]
    if end is not None:
        parts.append(("<=%s" if inclusive else "<%s") % end)
    return ", ".join(parts) or "all versions"


def is_breaking(ecosystem: str, old: str, new: str) -> bool:
    """Whether the version numbers announce breaking changes. In 0.x, the minor number does."""
    before, after = parse(ecosystem, old), parse(ecosystem, new)
    if before.major != after.major:
        return True
    return before.major == 0 and before.release[1:2] != after.release[1:2]


def highest(ecosystem: str, texts: Iterable[Optional[str]]) -> Optional[str]:
    known = [t for t in texts if t]
    return max(known, key=lambda t: parse(ecosystem, t)) if known else None
