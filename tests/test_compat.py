"""PHP / WordPress compatibility and WordPress core reporting (HTTP mocked)."""

import json
import time
from datetime import date

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from wpackagist_mcp import server as S

# slug: (requires_php, requires, tested)
PLUGINS = {
    "fine": ("7.4", "6.0", "7.2"),
    "newphp": ("8.3", "6.0", "7.2"),
    "newwp": ("7.4", "7.2", "7.2"),
    "untested": ("7.4", "6.0", "6.9.12"),
    "silent": (False, False, False),
}


def handler(request: httpx.Request) -> httpx.Response:
    url, host = str(request.url), request.url.host
    if host == "repo.packagist.org":
        name = request.url.path[len("/p2/"):-len(".json")]
        # Composer 2 minified metadata: later entries only list what changed
        return httpx.Response(200, json={"minified": "composer/2.0", "packages": {name: [
            {"name": name, "version": v} for v in ("7.2", "7.1.5", "7.1.3", "6.4.9", "6.4.2", "7.3-RC1")]}})
    if "version-check" in url:
        return httpx.Response(200, json={"offers": [{"version": "7.2", "php_version": "7.4"}]})
    slug = next(s for s in PLUGINS if s in url)
    if host == "wp-packages.org":
        return httpx.Response(200, json={"packages": {f"wp-plugin/{slug}": [{"version": "1.0"}, {"version": "2.0"}]}})
    php, wp, tested = PLUGINS[slug]
    return httpx.Response(200, json={
        "slug": slug, "version": "2.0", "last_updated": "2023-01-05 1:00pm GMT" if slug == "silent" else "2026-12-01",
        "versions": {"1.0": "", "2.0": ""}, "requires_php": php, "requires": wp, "tested": tested})


@pytest.fixture(autouse=True)
def mock_http(monkeypatch):
    monkeypatch.setattr(S, "_today", lambda: date(2026, 12, 23))
    monkeypatch.setattr(S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def project(tmp_path, php=">=8.2", platform=None, core="7.1.3", locked="1.0", core_constraint=None):
    req = {f"wp-plugin/{s}": "*" for s in PLUGINS}
    req.update({"php": php} if php else {})
    req.update({"roots/wordpress": core_constraint or core} if core else {})
    doc = {"name": "acme/site", "require": req, "config": {"platform": {"php": platform}} if platform else {}}
    (tmp_path / "composer.json").write_text(json.dumps(doc))
    pk = [{"name": f"wp-plugin/{s}", "version": locked} for s in PLUGINS]
    if core:
        pk += [{"name": "roots/wordpress", "version": core}, {"name": "roots/wordpress-no-content", "version": core}]
    (tmp_path / "composer.lock").write_text(json.dumps({"packages": pk}))
    return str(tmp_path)


async def audit(path, **kw):
    r = json.loads(await S.wpackagist_audit_project(path, **kw))
    return r, {k.split("/")[1]: v for k, v in r["packages"].items()}


async def test_latest_shows_requirements():
    for name in ("newphp", "wp-plugin/newphp"):
        r = json.loads(await S.wpackagist_get_latest_version(name))
        assert r["requirements"] == {"version": "2.0", "php": "8.3", "wordpress": "6.0", "tested_up_to": "7.2"}
    r = json.loads(await S.wpackagist_get_latest_version("silent"))
    assert r["requirements"] == {"version": "2.0", "php": None, "wordpress": None, "tested_up_to": None}
    assert "2023-01-05" in r["warnings"][0]  # looks abandoned


async def test_exact_php_and_wordpress(tmp_path):
    r, p = await audit(project(tmp_path, platform="8.2.10"))
    env = r["environment"]
    assert (env["php"], env["php_exact"], env["wordpress"], env["wordpress_exact"]) == ("8.2.10", True, "7.1.3", True)
    assert p["fine"]["compatibility"] == {"checked_version": "2.0", "compatible": True, "tested_with_your_wordpress": True}
    assert p["fine"]["status"] == "update available: run composer update"
    c = p["newphp"]["compatibility"]
    assert c["compatible"] is False and "needs PHP 8.3" in c["issues"][0] and "8.2.10" in c["issues"][0]
    assert "NOT compatible" in p["newphp"]["status"]
    assert p["newwp"]["compatibility"]["compatible"] is False
    c = p["untested"]["compatibility"]
    assert c["compatible"] is True and c["tested_with_your_wordpress"] is False and "6.9" in c["issues"][0]
    c = p["silent"]["compatibility"]
    assert c["compatible"] is None and c["tested_with_your_wordpress"] is None
    s = r["summary"]
    assert (s["incompatible"], s["maybe_incompatible"], s["not_tested_with_your_wordpress"]) == (2, 0, 1)


async def test_php_range_is_only_a_maybe(tmp_path):
    # ">=8.2" says nothing about the PHP the server really runs
    r, p = await audit(project(tmp_path))
    assert r["environment"]["php"] == "8.2" and r["environment"]["php_exact"] is False
    c = p["newphp"]["compatibility"]
    assert c["compatible"] is None and "php_version" in c["issues"][0]
    assert "check compatibility" in p["newphp"]["status"]
    assert r["summary"]["maybe_incompatible"] == 1


async def test_arguments_override(tmp_path):
    r, p = await audit(project(tmp_path), php_version="8.3.1", wp_version="7.2")
    assert p["newphp"]["compatibility"]["compatible"] is True
    assert p["newwp"]["compatibility"]["compatible"] is True
    assert "argument" in r["environment"]["php_source"]
    with pytest.raises(ToolError, match="php_version"):
        await S.wpackagist_audit_project(str(tmp_path), php_version="latest")


async def test_unknown_environment(tmp_path):
    r, p = await audit(project(tmp_path, php=None, core=None))
    assert r["environment"]["php"] is None and r["environment"]["wordpress"] is None
    assert p["fine"]["compatibility"]["compatible"] is None
    assert "wordpress_core" not in r


async def test_partly_known_environment_is_not_reported_as_compatible(tmp_path):
    _, p = await audit(project(tmp_path, php=None))
    c = p["fine"]["compatibility"]
    assert c["compatible"] is None and "PHP" in c["issues"][0]


async def test_wordpress_core(tmp_path):
    r, _ = await audit(project(tmp_path, core="6.4.2"))
    core = r["wordpress_core"]
    assert core["package"] == "roots/wordpress" and core["installed_version"] == "6.4.2"
    assert core["latest_version"] == "7.2" and core["newest_in_branch"] == "6.4.9"
    assert core["update_available"] is True and "6.4.9" in core["status"]
    assert core["compatibility"]["compatible"] is True
    assert r["summary"]["total_wordpress_deps"] == len(PLUGINS)


async def test_core_only_project(tmp_path):
    (tmp_path / "composer.json").write_text('{"require": {"johnpbloch/wordpress": "^7.0"}}')
    r = json.loads(await S.wpackagist_audit_project(str(tmp_path)))
    assert r["wordpress_core"]["latest_version"] == "7.2" and r["packages"] == {}


async def test_core_lookup_failure_is_not_fatal(tmp_path, monkeypatch):
    async def fail(*a, **k):
        raise httpx.ConnectTimeout("x")

    monkeypatch.setattr(S, "fetch_core", fail)
    r, p = await audit(project(tmp_path))
    assert "error" in r["wordpress_core"] and p["fine"]["latest_version"] == "2.0"


async def test_parse_composer_json_environment():
    doc = {"require": {"php": "^8.1", "roots/wordpress": "7.1.3", "wp-plugin/newphp": "^1.0"}}
    r = json.loads(await S.wpackagist_parse_composer_json(json.dumps(doc)))
    assert r["environment"]["php"] == "8.1" and r["environment"]["wordpress"] == "7.1.3"
    assert r["environment"]["wordpress_exact"] is True
    assert r["wordpress_core"]["constraint_lower_bound"] == "7.1.3"
    assert r["packages"]["wp-plugin/newphp"]["compatibility"]["compatible"] is None


async def test_check_updates_with_versions():
    r = json.loads(await S.wpackagist_check_updates(["newphp:1.0", "fine:2.0"], php_version="8.1", wp_version="7.2"))
    p = r["packages"]
    assert p["wpackagist-plugin/newphp"]["compatibility"]["compatible"] is False
    assert "NOT compatible" in p["wpackagist-plugin/newphp"]["status"]
    assert p["wpackagist-plugin/fine"]["compatibility"]["compatible"] is True
    r = json.loads(await S.wpackagist_check_updates(["newphp:1.0"]))
    assert "compatibility" not in r["packages"]["wpackagist-plugin/newphp"]
    assert r["packages"]["wpackagist-plugin/newphp"]["requirements"]["php"] == "8.3"


@pytest.mark.parametrize("cfg", [[], {"platform": []}, {"platform": {"php": False}}, {"platform": {"php": 8}}])
async def test_odd_platform_config(tmp_path, cfg):
    (tmp_path / "composer.json").write_text(json.dumps({"config": cfg, "require": {"php": 8, "wp-plugin/fine": "*"}}))
    r = json.loads(await S.wpackagist_audit_project(str(tmp_path)))
    assert r["environment"]["php"] is None


def test_partial_version_is_a_maybe():
    env = S._environment({}, {}, "8.2", "7.2")
    req = {"version": "1", "php": "8.2.1", "wordpress": None, "tested_up_to": None}
    assert S._compatibility(req, env)["compatible"] is None
    assert S._compatibility({**req, "php": "8.20"}, env)["compatible"] is False


def test_long_php_constraint_is_ignored_quickly():
    start = time.perf_counter()
    env = S._environment({"require": {"php": " " * 400_000 + "x"}}, {}, None, None)
    assert env["php"] is None and time.perf_counter() - start < 0.5


@pytest.mark.parametrize("value,php,exact", [
    ("8.2", "8.2", True), (" == 8.2.1 ", "8.2.1", True), ("=8.2", "8.2", True), ("^8.2", "8.2", False), ("8.2.*", "8.2", False),
])
def test_php_constraint_forms(value, php, exact):
    env = S._environment({"require": {"php": value}}, {}, None, None)
    assert (env["php"], env["php_exact"]) == (php, exact)
