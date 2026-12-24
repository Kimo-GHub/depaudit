import json
from pathlib import Path

import pytest

from depaudit import cvss
from depaudit.semver import Range, SemVer
from depaudit.versions import contains, describe, intervals, is_breaking, parse

NODE = json.loads((Path(__file__).parent / "data" / "node_semver.json").read_text("utf-8"))


def test_ranges_agree_with_node_semver():
    wrong = [row for row in NODE["satisfies"] if Range(row[0]).matches(SemVer(row[1])) != row[2]]
    assert wrong == []


def test_comparison_agrees_with_node_semver():
    for left, right, expected in NODE["compare"]:
        a, b = SemVer(left), SemVer(right)
        assert (a > b) - (a < b) == expected, (left, right)


@pytest.mark.parametrize("text", ["", "1.2", "latest", "1.2.3.4", "1.2.x"])
def test_invalid_semver_is_rejected(text):
    with pytest.raises(ValueError):
        SemVer(text)


def test_best_version_skips_prereleases():
    assert Range("^1.0.0").best(["1.0.0", "1.9.0", "1.10.0", "1.11.0-beta", "2.0.0"]) == "1.10.0"
    assert Range("^3.0.0").best(["1.0.0"]) is None


def affected(ecosystem, events, version):
    return any(contains(i, parse(ecosystem, version)) for i in intervals(ecosystem, events))


def test_intervals_with_two_fixed_branches():
    events = [{"introduced": "3.2"}, {"fixed": "3.2.5"}, {"introduced": "4.0"}, {"fixed": "4.0.2"}]
    results = {v: affected("PyPI", events, v) for v in ("3.1", "3.2", "3.2.4", "3.2.5", "4.0.1", "4.0.2")}
    assert results == {
        "3.1": False, "3.2": True, "3.2.4": True, "3.2.5": False, "4.0.1": True, "4.0.2": False,
    }  # fmt: skip


def test_interval_events_may_be_unordered():
    events = [{"fixed": "1.10.0"}, {"introduced": "1.9.0"}]
    assert affected("npm", events, "1.9.5")
    assert not affected("npm", events, "1.10.0")


def test_last_affected_is_included():
    events = [{"introduced": "0"}, {"last_affected": "2.0"}]
    assert affected("PyPI", events, "2.0")
    assert not affected("PyPI", events, "2.0.1")
    assert describe(intervals("PyPI", events)[0]) == "<=2.0"


def test_no_fix_means_every_later_version():
    assert affected("npm", [{"introduced": "1.0.0"}], "99.0.0")


@pytest.mark.parametrize(
    "ecosystem, old, new, expected",
    [
        ("npm", "1.2.3", "1.9.0", False),
        ("npm", "1.2.3", "2.0.0", True),
        ("npm", "0.3.1", "0.7.0", True),
        ("npm", "0.3.1", "0.3.9", False),
        ("PyPI", "3.2", "4.0", True),
        ("PyPI", "3.2", "3.2.5", False),
    ],
)
def test_breaking_upgrades(ecosystem, old, new, expected):
    assert is_breaking(ecosystem, old, new) is expected


@pytest.mark.parametrize(
    "vector, score",
    [
        # Published examples from FIRST and NVD.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None),
        ("CVSS:3.1/AV:N", None),
        ("nonsense", None),
    ],
)
def test_cvss_scores(vector, score):
    assert cvss.base_score(vector) == score


def test_cvss_ratings():
    assert [cvss.rating(s) for s in (3.9, 4.0, 7.0, 9.0)] == ["low", "medium", "high", "critical"]
