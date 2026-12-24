import json

import pytest
from conftest import FakeClient, advisory

from depaudit.models import DepAuditError
from depaudit.osv import OSV, build

PINNED = {"requirements.txt": "demo==1.0\n"}


def only(result):
    assert len(result.vulnerable) == 1
    return result.vulnerable[0]


def test_clean_project(run):
    result = run(PINNED)
    assert result.vulnerable == [] and len(result.packages) == 1
    assert not result.fails("low")


def test_finding_and_upgrade(run):
    result = run(
        PINNED,
        [advisory("GHSA-1", "demo", "1.2", aliases=["CVE-2026-1"])],
        {"demo": ["1.0", "1.1", "1.2", "1.3"]},
    )
    package = only(result)
    vulnerability = package.vulnerabilities[0]
    assert (vulnerability.label, vulnerability.severity) == ("CVE-2026-1", "high")
    assert (vulnerability.affected, vulnerability.fixed) == ("<1.2", "1.2")
    assert (package.safe_version, package.unfixed, package.breaking) == ("1.2", 0, False)


def test_upgrade_is_checked_again_until_clean(run):
    """The fix for one problem can contain another, as in lodash 4.18.0."""
    package = only(
        run(
            PINNED,
            [
                advisory("GHSA-1", "demo", "1.2"),
                advisory("GHSA-2", "demo", "1.4", introduced="1.2"),
                advisory("GHSA-3", "demo", "2.1", introduced="1.4"),
            ],
            {"demo": ["1.0", "1.2", "1.3", "1.4", "2.0", "2.1", "2.2"]},
        )
    )
    assert [v.id for v in package.vulnerabilities] == ["GHSA-1"]
    assert (package.safe_version, package.breaking) == ("2.1", True)


def test_unpublished_fix_uses_the_next_release(run):
    package = only(run(PINNED, [advisory("GHSA-1", "demo", "1.2")], {"demo": ["1.0", "1.3rc1", "1.3"]}))
    assert package.safe_version == "1.3"


def test_problem_without_a_fix(run):
    package = only(run(PINNED, [advisory("GHSA-1", "demo")], {"demo": ["1.0", "2.0"]}))
    assert package.safe_version is None and package.unfixed == 1


def test_partial_fix_is_stated(run):
    package = only(
        run(PINNED, [advisory("GHSA-1", "demo", "1.2"), advisory("GHSA-2", "demo")], {"demo": ["1.0", "1.2"]})
    )
    assert (package.safe_version, package.unfixed) == ("1.2", 1)


def test_malicious_package_gets_no_upgrade(run):
    package = only(run(PINNED, [advisory("MAL-2026-1", "demo", "1.2", severity=None)], {"demo": ["1.2"]}))
    assert package.severity == "critical" and package.safe_version is None


def test_ranges_use_the_newest_matching_release(run):
    result = run(
        {"requirements.txt": "demo>=1,<2\n", "package.json": '{"dependencies": {"web": "^1.0.0"}}'},
        published={"demo": ["1.0", "1.9", "2.0"], "web": ["1.0.0", "1.5.0", "2.0.0"]},
    )
    assert [(p.name, p.version) for p in result.packages] == [("demo", "1.9"), ("web", "1.5.0")]
    assert result.packages[0].resolved_from == "<2,>=1"


def test_what_was_not_checked_is_reported(run):
    files = {"requirements.txt": "unknown\ndemo>=1\n"}
    assert [s.reason for s in run(files, published={"demo": ["1.0"]}).skipped] == ["no published version matches"]
    offline = run(files, resolve=False)
    assert len(offline.skipped) == 2 and not any("pypi" in c for c in offline.client.calls)


def test_ignore_matches_any_identifier(run):
    result = run(PINNED, [advisory("GHSA-1", "demo", aliases=["CVE-2026-1"])], ignore=["cve-2026-1", "CVE-0"])
    assert result.vulnerable == [] and result.ignored == ["CVE-2026-1"]


def test_dev_dependencies_can_be_left_out(run):
    files = {"package.json": '{"dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "1.0.0"}}'}
    assert len(run(files).packages) == 2
    assert [p.name for p in run(files, include_dev=False).packages] == ["a"]


@pytest.mark.parametrize(
    "severity, threshold, fails",
    [
        ("LOW", "low", True), ("LOW", "medium", False), ("MODERATE", "medium", True),
        ("HIGH", "critical", False), ("CRITICAL", "none", False), (None, "critical", True),
    ],
)  # fmt: skip
def test_threshold(run, severity, threshold, fails):
    assert run(PINNED, [advisory("GHSA-1", "demo", severity=severity)]).fails(threshold) is fails


def test_all_pages_are_read(run):
    many = [advisory("GHSA-%d" % n, "demo") for n in range(7)]
    assert run(PINNED, many, page_size=3).vulnerability_count == 7


KEY = ("PyPI", "demo", "1.0")


def test_same_problem_from_two_databases_counts_once():
    github = advisory("GHSA-1", "Demo", "1.2", aliases=["CVE-2026-1"], severity="MODERATE")
    python = advisory("PYSEC-1", "demo", "1.2", aliases=["CVE-2026-1", "GHSA-1"], severity=None)
    other = advisory("GHSA-2", "demo", aliases=["CVE-2026-2"])
    found = build(KEY, [python, github, other])
    assert [(v.id, v.severity) for v in found] == [("GHSA-2", "high"), ("GHSA-1", "medium")]


def test_withdrawn_advisories_are_dropped():
    assert build(KEY, [advisory("GHSA-1", "demo", withdrawn="2026-01-01T00:00:00Z")]) == []


def test_severity_from_cvss():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    record = advisory("PYSEC-1", "demo", severity=None)
    record["severity"] = [{"type": "CVSS_V3", "score": vector}]
    found = build(KEY, [record])[0]
    assert (found.severity, found.cvss) == ("critical", 9.8)


def test_cache_is_used_until_the_advisory_changes(tmp_path):
    first = advisory("GHSA-1", "demo")
    OSV(FakeClient([first]), tmp_path).lookup([KEY])

    again = FakeClient([first])
    OSV(again, tmp_path).lookup([KEY])
    assert not any("/vulns/" in call for call in again.calls)

    changed = FakeClient([dict(first, modified="2026-02-02T00:00:00Z", summary="New text")])
    assert OSV(changed, tmp_path).lookup([KEY])[KEY][0].summary == "New text"


def test_damaged_cache_is_replaced(tmp_path):
    (tmp_path / "GHSA-1.json").write_text("{broken")
    assert len(OSV(FakeClient([advisory("GHSA-1", "demo")]), tmp_path).lookup([KEY])[KEY]) == 1
    assert json.loads((tmp_path / "GHSA-1.json").read_text())["record"]["id"] == "GHSA-1"


def test_identifier_cannot_escape_the_cache(tmp_path):
    with pytest.raises(DepAuditError):
        OSV(FakeClient([advisory("../../evil", "demo")]), tmp_path).lookup([KEY])


def test_short_answer_from_osv_is_an_error():
    client = FakeClient()
    client.post = lambda url, body: {"results": []}
    with pytest.raises(DepAuditError):
        OSV(client).lookup([KEY])
