"""npm version comparison and ranges (the subset of node-semver that npm uses)."""

from __future__ import annotations

import re
from functools import total_ordering
from typing import Iterable, List, Optional, Tuple

_ID = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_FULL = re.compile(r"^[v=\s]*(\d+)\.(\d+)\.(\d+)(?:-(%s))?(?:\+%s)?$" % (_ID, _ID))
_PART = r"(\d+|[xX*])"
_PARTIAL = r"[v=\s]*%s(?:\.%s(?:\.%s(?:-(%s))?(?:\+%s)?)?)?" % (_PART, _PART, _PART, _ID, _ID)
_COMPARATOR = re.compile(r"^(\^|~>?|>=|<=|>|<|=)?\s*%s$" % _PARTIAL)
_HYPHEN = re.compile(r"^\s*(%s)\s+-\s+(%s)\s*$" % (_PARTIAL, _PARTIAL))


@total_ordering
class SemVer:
    """A semantic version, ordered as described in semver.org section 11."""

    def __init__(self, text: str):
        match = _FULL.match(text.strip())
        if not match:
            raise ValueError("not a semantic version: %r" % text)
        self.release: Tuple[int, int, int] = tuple(int(g) for g in match.groups()[:3])  # type: ignore
        self.pre: Tuple[str, ...] = tuple(match.group(4).split(".")) if match.group(4) else ()

    @classmethod
    def of(cls, major: int, minor: int, patch: int, pre: str = "") -> "SemVer":
        return cls("%d.%d.%d%s" % (major, minor, patch, "-" + pre if pre else ""))

    @property
    def is_prerelease(self) -> bool:
        return bool(self.pre)

    @property
    def major(self) -> int:
        return self.release[0]

    def _key(self):
        # A release sorts after its own prereleases; numeric parts before text.
        pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in self.pre)
        return (self.release, not self.pre, pre)

    def __eq__(self, other):
        return isinstance(other, SemVer) and self._key() == other._key()

    def __lt__(self, other):
        return self._key() < other._key()

    def __hash__(self):
        return hash(self._key())

    def __str__(self):
        return "%d.%d.%d" % self.release + ("-" + ".".join(self.pre) if self.pre else "")


Comparator = Tuple[str, SemVer]


def _expand(op: str, major, minor, patch, pre) -> List[Comparator]:
    """Turn one comparator such as ^1.2 into simple >= and < bounds."""

    def number(part) -> Optional[int]:
        return None if part is None or part in "xX*" else int(part)

    ma, mi, pa = number(major), number(minor), number(patch)
    if ma is None:
        mi = pa = None
    if mi is None:
        pa = None
    if pa is None:
        pre = None
    if ma is None:
        # "<*" and ">*" match nothing; every other form of "*" matches anything.
        return [("<", SemVer("0.0.0-0"))] if op in ("<", ">") else [(">=", SemVer("0.0.0"))]

    low = SemVer.of(ma, mi or 0, pa or 0, pre or "")
    if mi is None:
        after = SemVer.of(ma + 1, 0, 0, "0")
    elif pa is None:
        after = SemVer.of(ma, mi + 1, 0, "0")
    else:
        after = None

    if op == "^":
        if ma > 0 or mi is None:
            high = SemVer.of(ma + 1, 0, 0, "0")
        elif mi > 0 or pa is None:
            high = SemVer.of(0, mi + 1, 0, "0")
        else:
            high = SemVer.of(0, 0, pa + 1, "0")
        return [(">=", low), ("<", high)]
    if op.startswith("~"):
        high = SemVer.of(ma + 1, 0, 0, "0") if mi is None else SemVer.of(ma, mi + 1, 0, "0")
        return [(">=", low), ("<", high)]
    if after is None:
        return [(op or "=", low)]
    if op in ("", "="):
        return [(">=", low), ("<", after)]
    if op == ">":
        return [(">=", SemVer(str(after)[:-2]))]
    if op == "<=":
        return [("<", after)]
    if op == "<":
        return [("<", SemVer(str(low) + "-0"))]
    return [(op, low)]


class Range:
    """An npm version range, for example "^1.2.0 || >=3 <4"."""

    def __init__(self, text: str):
        # Like npm, treat ">=0.0.0" as no bound at all.
        lowest = (">=", SemVer("0.0.0"))
        self.sets: List[List[Comparator]] = [[c for c in self._parse(part) if c != lowest] for part in text.split("||")]
        if [] in self.sets:  # one alternative allows everything
            self.sets = [[]]

    @staticmethod
    def _parse(text: str) -> List[Comparator]:
        hyphen = _HYPHEN.match(text)
        if hyphen:
            groups = hyphen.groups()
            low = _expand(">=", *groups[1:5])
            high = _expand("<=", *groups[6:10])
            return low + ([] if groups[6] in ("x", "X", "*") else high)
        text = re.sub(r"(\^|~>?|>=|<=|>|<|=)\s+", r"\1", text.strip())
        result: List[Comparator] = []
        for token in text.split() or ["*"]:
            match = _COMPARATOR.match(token)
            if not match:
                raise ValueError("not a version range: %r" % text)
            result += _expand(match.group(1) or "", *match.groups()[1:])
        return result

    def matches(self, version: SemVer) -> bool:
        return any(self._matches(version, comparators) for comparators in self.sets)

    @staticmethod
    def _matches(version: SemVer, comparators: List[Comparator]) -> bool:
        tests = {
            ">=": lambda b: version >= b,
            "<=": lambda b: version <= b,
            ">": lambda b: version > b,
            "<": lambda b: version < b,
            "=": lambda b: version == b,
        }
        if not all(tests[op](bound) for op, bound in comparators):
            return False
        if not version.is_prerelease:
            return True
        # npm only offers a prerelease if the range names one of the same release.
        return any(b.is_prerelease and b.release == version.release for _, b in comparators)

    def best(self, versions: Iterable[str]) -> Optional[str]:
        """The highest version in the range, or None."""
        found = []
        for text in versions:
            try:
                version = SemVer(text)
            except ValueError:
                continue
            if self.matches(version):
                found.append((version, text))
        return max(found, key=lambda pair: pair[0])[1] if found else None
