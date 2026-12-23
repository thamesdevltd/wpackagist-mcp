"""wpackagist_audit_project: composer.json + composer.lock read from disk (HTTP mocked)."""

import json
from datetime import date

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from wpackagist_mcp import server as S

VERSIONS = ["1.0", "1.4", "1.5", "2.0", "2.1", "3.0-beta1"]


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.host == "wp-packages.org":
        name = request.url.path[len("/p2/"):-len(".json")]
        return httpx.Response(200, json={"packages": {name: [{"version": v} for v in VERSIONS]}})
    if "gone" in str(request.url):
        return httpx.Response(404, json={"error": "closed", "reason_text": "Security Issue"})
    return httpx.Response(200, json={"slug": "x", "version": "2.1", "versions": {v: "" for v in VERSIONS}})


@pytest.fixture(autouse=True)
def mock_http(monkeypatch):
    monkeypatch.setattr(S, "_today", lambda: date(2026, 12, 23))
    monkeypatch.setattr(S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def project(tmp_path, require=None, lock=None, require_dev=None, lock_dev=None):
    if require is not None:
        (tmp_path / "composer.json").write_text(json.dumps(
            {"name": "acme/site", "require": require, "require-dev": require_dev or {}}))
    if lock is not None:
        as_list = lambda d: [{"name": k, "version": v} for k, v in (d or {}).items()]  # noqa: E731
        (tmp_path / "composer.lock").write_text(json.dumps(
            {"packages": as_list(lock), "packages-dev": as_list(lock_dev)}))
    return str(tmp_path)


async def audit(path, **kw):
    return json.loads(await S.wpackagist_audit_project(path, **kw))


@pytest.mark.parametrize("constraint,locked,newest,update,status", [
    ("^2.0", "2.1", "2.1", False, "up to date"),
    ("^2.0", "2.0", "2.1", True, "update available: run composer update"),
    ("^1.0", "1.4", "1.5", True, "composer update gives 1.5; widen the constraint to get 2.1"),
    ("^1.0", "1.5", "1.5", True, "newest its constraint allows; widen it to get 2.1"),
    ("1.4", "1.4", "1.4", True, "newest its constraint allows; widen it to get 2.1"),
    ("*", "3.0-beta1", "2.1", False, "installed version is newer than the latest release"),
    ("dev-trunk", "dev-trunk", None, None, "tracks a dev branch/commit; compare manually"),
    ("nonsense!", "2.0", None, True, "update available, but the constraint was not understood"),
])
async def test_locked_version_is_used(tmp_path, constraint, locked, newest, update, status):
    r = await audit(project(tmp_path, {"wp-plugin/a": constraint}, {"wp-plugin/a": locked}))
    row = r["packages"]["wp-plugin/a"]
    assert row["installed_version"] == locked
    assert row["newest_in_constraint"] == newest
    assert row["update_available"] is update
    assert row["status"] == status
    assert "constraint_lower_bound" not in row


async def test_paths_accepted(tmp_path):
    root = project(tmp_path, {"wp-plugin/a": "^2.0"}, {"wp-plugin/a": "2.0"})
    results = [await audit(p) for p in (root, root + "/composer.json", root + "/composer.lock")]
    assert results[0] == results[1] == results[2]


async def test_lock_out_of_sync(tmp_path):
    r = await audit(project(tmp_path, {"wp-plugin/a": "^2.0", "wp-plugin/b": "^2.0"}, {"wp-plugin/a": "1.4"}))
    assert "does not match" in r["packages"]["wp-plugin/a"]["warnings"][0]
    assert r["packages"]["wp-plugin/b"]["installed_version"] is None
    assert "not in composer.lock" in r["packages"]["wp-plugin/b"]["status"]
    assert r["summary"]["not_in_lock"] == 1 and r["summary"]["up_to_date"] == 0


async def test_transitive_and_lock_only(tmp_path):
    r = await audit(project(tmp_path, {"acme/meta": "*"}, {"acme/meta": "1.0", "wp-plugin/a": "2.0"}))
    row = r["packages"]["wp-plugin/a"]
    assert row["source"] == "transitive" and row["update_available"] is True
    (tmp_path / "composer.json").unlink()
    r = await audit(str(tmp_path))
    assert r["packages"]["wp-plugin/a"]["source"] == "composer.lock"
    assert r["packages"]["wp-plugin/a"]["installed_version"] == "2.0"


async def test_dev_packages(tmp_path):
    root = project(tmp_path, {"wp-plugin/a": "*"}, {"wp-plugin/a": "2.1"},
                   {"wp-plugin/d": "*"}, {"wp-plugin/d": "1.0", "wp-plugin/dt": "1.0"})
    r = await audit(root)
    assert set(r["packages"]) == {"wp-plugin/a"} and r["summary"]["dev_packages_skipped"] == 2
    r = await audit(root, include_dev=True)
    assert set(r["packages"]) == {"wp-plugin/a", "wp-plugin/d", "wp-plugin/dt"}
    assert r["packages"]["wp-plugin/d"]["source"] == "require-dev"


async def test_closed_plugin_keeps_installed_version(tmp_path):
    r = await audit(project(tmp_path, {"wpackagist-plugin/gone": "*"}, {"wpackagist-plugin/gone": "1.0"}))
    row = r["packages"]["wpackagist-plugin/gone"]
    assert "CLOSED" in row["error"] and row["installed_version"] == "1.0"


async def test_no_lock_falls_back_to_constraint(tmp_path):
    r = await audit(project(tmp_path, {"wp-plugin/a": "^1.0"}))
    row = r["packages"]["wp-plugin/a"]
    assert row["constraint_lower_bound"] == "1.0" and row["newest_in_constraint"] == "1.5"
    assert "installed_version" not in row
    assert "No composer.lock" in r["note"]


async def test_only_composer_files_are_read(tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text('{"token": "hunter2"}')
    for bad in (str(secret), "relative/dir", str(tmp_path / "missing"), str(tmp_path)):
        with pytest.raises(ToolError) as e:
            await S.wpackagist_audit_project(bad)
        assert "hunter2" not in str(e.value)


@pytest.mark.parametrize("content", ["{nope", "[]", '{"packages": 5}', '{"packages": [1, {"name": 2}]}', "\xff"])
async def test_odd_lock_files(tmp_path, content):
    project(tmp_path, {"wp-plugin/a": "*"})
    (tmp_path / "composer.lock").write_bytes(content.encode("latin-1"))
    try:
        await S.wpackagist_audit_project(str(tmp_path))
    except ToolError as e:
        assert "composer.lock" in str(e)


async def test_symlinked_file_does_not_leak(tmp_path):
    (tmp_path / "x").write_text("hunter2")
    (tmp_path / "composer.lock").symlink_to(tmp_path / "x")
    with pytest.raises(ToolError) as e:
        await S.wpackagist_audit_project(str(tmp_path))
    assert "hunter2" not in str(e.value)


async def test_parse_composer_json_reports_newest_in_constraint():
    r = json.loads(await S.wpackagist_parse_composer_json('{"require": {"wp-plugin/a": "^1.0"}}'))
    row = r["packages"]["wp-plugin/a"]
    assert row["newest_in_constraint"] == "1.5" and row["latest_version"] == "2.1"
    assert "OUTSIDE" in row["status"] and "1.5" in row["status"]


@pytest.mark.parametrize("path", [r"\\host\share", "//host/share", r"\/host\share", r"\\?\UNC\host\share", r"\\.\pipe\x", " //host/share"])
async def test_network_paths_rejected_before_touching_disk(monkeypatch, path):
    def boom(_):
        raise AssertionError("filesystem touched")

    monkeypatch.setattr(S, "_read_composer_file", boom)
    with pytest.raises(ToolError, match="Network and device paths"):
        await S.wpackagist_audit_project(path)
