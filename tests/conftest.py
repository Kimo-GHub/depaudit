"""Offline stand-ins for OSV, PyPI and npm, so that the tests need no network."""

import pytest

from depaudit.audit import audit
from depaudit.osv import API, OSV
from depaudit.registry import Registry


def advisory(identifier, name, fixed=None, introduced="0", ecosystem="PyPI", severity="HIGH", **extra):
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    kind = "SEMVER" if ecosystem == "npm" else "ECOSYSTEM"
    record = {
        "id": identifier,
        "modified": "2026-01-01T00:00:00Z",
        "summary": "Problem " + identifier,
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [{"type": kind, "events": events}],
            }
        ],
    }
    if severity:
        record["database_specific"] = {"severity": severity}
    record.update(extra)
    return record


class FakeClient:
    """Answers like the real services, from advisories and version lists given by a test."""

    def __init__(self, advisories=(), published=None, page_size=1000):
        self.advisories = {a["id"]: a for a in advisories}
        self.published = published or {}
        self.page_size = page_size
        self.calls = []

    def post(self, url, body):
        from depaudit.osv import _match

        self.calls.append(url)
        results = []
        for query in body["queries"]:
            key = (query["package"]["ecosystem"], query["package"]["name"], query["version"])
            hits = [{"id": a["id"], "modified": a["modified"]} for a in self.advisories.values() if _match(key, a)[0]]
            start = int(query.get("page_token") or 0)
            answer = {"vulns": hits[start : start + self.page_size]}
            if start + self.page_size < len(hits):
                answer["next_page_token"] = str(start + self.page_size)
            results.append(answer)
        return {"results": results}

    def get(self, url, accept="application/json"):
        self.calls.append(url)
        if url.startswith(API):
            return self.advisories.get(url.rsplit("/", 1)[1])
        name = url.rstrip("/").rsplit("/", 1)[1].replace("%2F", "/")
        versions = self.published.get(name)
        if versions is None:
            return None
        if "npmjs" in url:
            stable = [v for v in versions if "-" not in v]
            return {"versions": {v: {} for v in versions}, "dist-tags": {"latest": stable[-1]}}
        return {
            "versions": versions,
            "files": [{"filename": "%s-%s.tar.gz" % (name, v), "yanked": False} for v in versions],
        }


@pytest.fixture
def run(tmp_path):
    """Write files, audit them with the fake services, and return the result."""

    def _run(files, advisories=(), published=None, page_size=1000, **options):
        for name, content in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        client = FakeClient(advisories, published, page_size)
        result = audit([tmp_path], OSV(client), Registry(client), **options)
        result.client = client
        return result

    return _run
