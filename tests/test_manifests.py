import json

import pytest

from depaudit.manifests import discover, parse
from depaudit.models import DepAuditError


def read(path, content):
    path.write_text(content, encoding="utf-8")
    return parse(path)


def names(dependencies):
    return [(d.name, d.version, d.spec) for d in dependencies]


def test_requirements_syntax(tmp_path):
    dependencies, skipped = read(
        tmp_path / "requirements.txt",
        "# comment\n"
        "Django==3.2.0  # trailing comment\n"
        "requests[socks]>=2.0,<3\n"
        "Foo.Bar_baz == 1.0 ; python_version < '3'\n"
        "hashed==1.0 \\\n"
        "    --hash=sha256:aaaa \\\n"
        "    --hash=sha256:bbbb\n"
        "wild==1.*\n"
        "anything\n"
        "--index-url https://example.com/simple\n",
    )
    assert names(dependencies) == [
        ("django", "3.2.0", ""),
        ("requests", None, "<3,>=2.0"),
        ("foo-bar-baz", "1.0", ""),
        ("hashed", "1.0", ""),
        ("wild", None, "==1.*"),
        ("anything", None, ""),
    ]
    assert [d.line for d in dependencies] == [2, 3, 4, 5, 8, 9]
    assert skipped == []


def test_requirements_that_cannot_be_checked_are_reported(tmp_path):
    dependencies, skipped = read(
        tmp_path / "requirements.txt",
        "-e git+https://user:secret@example.com/a.git#egg=a\nb @ https://token@example.com/b.whl\n./local/c\n???\n",
    )
    assert dependencies == []
    assert len(skipped) == 4
    assert "secret" not in str(skipped) and "token" not in str(skipped)


def test_requirements_includes(tmp_path):
    (tmp_path / "base.txt").write_text("a==1.0\n-r requirements.txt\n")
    dependencies, _ = read(tmp_path / "requirements.txt", "-r base.txt\nb==2.0\n")
    assert [d.name for d in dependencies] == ["a", "b"]


def test_include_cannot_leave_the_project(tmp_path):
    (tmp_path / "private.txt").write_text("my-secret-line\n")
    project = tmp_path / "project"
    project.mkdir()
    dependencies, skipped = read(project / "requirements.txt", "-r ../private.txt\n")
    assert dependencies == []
    assert "outside the project" in skipped[0].reason
    assert "my-secret-line" not in str(skipped)


def test_missing_include_is_an_error(tmp_path):
    with pytest.raises(DepAuditError):
        read(tmp_path / "requirements.txt", "-r missing.txt\n")


def test_requirements_written_by_powershell(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes("django==3.2\r\n".encode("utf-16"))
    assert names(parse(path)[0]) == [("django", "3.2", "")]


def test_package_json(tmp_path):
    content = {
        "dependencies": {
            "exact": "1.2.3",
            "range": "^1.0.0",
            "alias": "npm:@scope/real@~2.0.0",
            "git": "github:user/repo",
            "short": "user/repo",
            "home": "~/x",
            "tilde": "~1.2.0",
            "file": "file:../x",
        },
        "devDependencies": {"tool": "latest"},
    }
    dependencies, skipped = read(tmp_path / "package.json", json.dumps(content, indent=2))
    assert [(d.name, d.version, d.spec, d.dev) for d in dependencies] == [
        ("exact", "1.2.3", "", False),
        ("range", None, "^1.0.0", False),
        ("@scope/real", None, "~2.0.0", False),
        ("tilde", None, "~1.2.0", False),
        ("tool", None, "latest", True),
    ]
    assert dependencies[0].line == 3
    assert len(skipped) == 4


LOCK = {
    "lockfileVersion": 3,
    "packages": {
        "": {"dependencies": {"web": "^1.0.0", "shared": "^2.0.0"}, "devDependencies": {"tool": "1"}},
        "node_modules/web": {"version": "1.0.0", "dependencies": {"shared": "^1.0.0", "deep": "*"}},
        "node_modules/web/node_modules/shared": {"version": "1.5.0"},
        "node_modules/shared": {"version": "2.0.0"},
        "node_modules/deep": {"version": "0.1.0"},
        "node_modules/tool": {"version": "1.0.0", "dev": True, "dependencies": {"deep": "*"}},
        "node_modules/renamed": {"name": "original", "version": "3.0.0"},
        "node_modules/local": {"resolved": "packages/local", "link": True},
        "node_modules/fromgit": {"version": "1.0.0", "resolved": "git+ssh://git@example.com/x.git"},
        "packages/local": {"version": "9.9.9"},
    },
}


def test_lockfile_with_origins(tmp_path):
    dependencies, skipped = read(tmp_path / "package-lock.json", json.dumps(LOCK, indent=2))
    found = {(d.name, d.version): (d.dev, d.via) for d in dependencies}
    assert found == {
        ("web", "1.0.0"): (False, ()),
        ("shared", "1.5.0"): (False, ("web",)),
        ("shared", "2.0.0"): (False, ()),
        ("deep", "0.1.0"): (False, ("tool", "web")),
        ("tool", "1.0.0"): (True, ()),
        ("original", "3.0.0"): (False, ()),
    }
    assert [s.what for s in skipped] == ["fromgit@1.0.0"]


def test_old_lockfile(tmp_path):
    content = {
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
            "c": {"version": "npm:real@3.0.0"},
        },
    }
    dependencies, _ = read(tmp_path / "package-lock.json", json.dumps(content))
    assert {(d.name, d.version, d.dev) for d in dependencies} == {
        ("a", "1.0.0", False),
        ("b", "2.0.0", True),
        ("real", "3.0.0", False),
    }


@pytest.mark.parametrize("content", ["{", "[]", "{}", '{"packages": 3}'])
def test_broken_lockfile_is_an_error(tmp_path, content):
    with pytest.raises(DepAuditError):
        read(tmp_path / "package-lock.json", content)


def test_discovery_prefers_the_lockfile(tmp_path):
    for name in ("requirements.txt", "requirements-dev.txt", "package.json", "package-lock.json", "x.txt"):
        (tmp_path / name).write_text("{}")
    assert [p.name for p in discover(tmp_path)] == [
        "requirements-dev.txt",
        "requirements.txt",
        "package-lock.json",
    ]
