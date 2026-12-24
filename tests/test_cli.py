import io
import json
import urllib.error

import pytest
from conftest import FakeClient, advisory

from depaudit import cli, http, report
from depaudit.models import DepAuditError

ADVISORIES = [
    advisory("GHSA-1", "demo", "2.0", aliases=["CVE-2026-1"], summary="Bad \x1b[31mthing | here"),
    advisory("GHSA-2", "demo", severity="LOW"),
]


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("fine==1.0\ndemo==1.0\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "Client", lambda: FakeClient(ADVISORIES, {"demo": ["1.0", "2.0"]}))
    monkeypatch.setattr(cli, "default_cache", lambda: tmp_path / "cache")
    return tmp_path


def test_text_report(project, capsys):
    assert cli.main([]) == 1
    output = capsys.readouterr().out
    assert "demo 1.0  [PyPI]" in output and "requirements.txt:2" in output
    assert "CVE-2026-1" in output and "fixed in 2.0; affects <2.0" in output
    assert "Upgrade to 2.0 (1 known problem left, with no fix yet)" in output
    assert "2 package versions checked, 2 vulnerabilities in 1 package (1 high, 1 low)." in output
    assert "\x1b" not in output


def test_exit_codes(project, capsys):
    assert cli.main(["--fail-on", "high"]) == 1
    assert cli.main(["--fail-on", "critical"]) == 0
    assert cli.main(["--ignore", "CVE-2026-1", "--ignore", "GHSA-2"]) == 0
    assert cli.main(["missing.txt"]) == 2
    (project / "requirements.txt").write_text("a @ https://example.com/a.whl\n")
    assert cli.main([]) == 0
    assert cli.main(["--strict"]) == 2


def test_empty_directory_is_an_error(project, capsys):
    (project / "empty").mkdir()
    assert cli.main(["empty"]) == 2
    assert "no requirements.txt" in capsys.readouterr().err


def test_json_report(project):
    assert cli.main(["-f", "json", "-o", "out.json"]) == 1
    data = json.loads((project / "out.json").read_text("utf-8"))
    assert data["summary"]["by_severity"] == {"critical": 0, "high": 1, "medium": 0, "low": 1, "unknown": 0}
    package = data["vulnerable"][0]
    assert package["locations"] == [{"file": "requirements.txt", "line": 2, "dev": False}]
    assert package["vulnerabilities"][0]["fixed_version"] == "2.0"


def test_markdown_report_escapes_untrusted_text(project, capsys):
    cli.main(["-f", "markdown"])
    output = capsys.readouterr().out
    assert "| demo 1.0 | high | [CVE-2026-1](https://osv.dev/vulnerability/GHSA-1)" in output


def test_sarif_report(project, capsys):
    cli.main(["-f", "sarif"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"GHSA-1", "GHSA-2"}
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 2


def test_network_failure_is_not_a_clean_result(project, monkeypatch, capsys):
    def fail(*_, **__):
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(cli, "Client", http.Client)
    monkeypatch.setattr(http.urllib.request, "urlopen", fail)
    monkeypatch.setattr(http.time, "sleep", lambda _: None)
    assert cli.main([]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "no route" in captured.err


class Response(io.BytesIO):
    headers = {}


def test_retry_after_a_server_error(monkeypatch):
    answers = [urllib.error.HTTPError("u", 503, "busy", {}, None), Response(b'{"ok": 1}')]

    def answer(*_, **__):
        item = answers.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(http.urllib.request, "urlopen", answer)
    monkeypatch.setattr(http.time, "sleep", lambda _: None)
    assert http.Client().get("https://example.com") == {"ok": 1}


def test_client_errors_are_not_retried(monkeypatch):
    def answer(*_, **__):
        raise urllib.error.HTTPError("u", 400, "bad", {}, None)

    monkeypatch.setattr(http.urllib.request, "urlopen", answer)
    client = http.Client()
    with pytest.raises(DepAuditError):
        client.get("https://example.com")
    assert client.requests == 1


def test_colour_only_changes_the_colour(project, capsys):
    from pathlib import Path

    from depaudit.audit import audit
    from depaudit.osv import OSV
    from depaudit.registry import Registry

    client = FakeClient(ADVISORIES, {"demo": ["1.0", "2.0"]})
    result = audit([Path(".")], OSV(client), Registry(client))
    import re

    assert re.sub(r"\x1b\[[\d;]*m", "", report.text(result, colour=True)) == report.text(result)
