"""Tool tests against a mocked HTTP layer (no network)."""

import json

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from wpackagist_mcp import server as S

WP_AKISMET = {
    "slug": "akismet",
    "version": "5.7.2",
    "last_updated": "2026-12-08 11:33am GMT",
    "versions": {
        "5.7.2": "https://downloads.wordpress.org/plugin/akismet.5.7.2.zip",
        "5.7.1": "https://downloads.wordpress.org/plugin/akismet.5.7.1.zip",
        "5.8-beta1": "https://downloads.wordpress.org/plugin/akismet.5.8-beta1.zip",
        "trunk": "https://downloads.wordpress.org/plugin/akismet.zip",
    },
}
WPP_AKISMET = {
    "packages": {
        "wp-plugin/akismet": [
            {"version": v, "dist": {"url": f"https://downloads.wordpress.org/plugin/akismet.{v}.zip"}}
            for v in ["5.6", "5.7.1", "5.7.2", "dev-trunk"]
        ]
    }
}
WPP_THEME = {"packages": {"wp-theme/twentytwentyfour": [{"version": "1.5"}, {"version": "1.6"}]}}
CLOSED = {"error": "closed", "reason": "security-issue", "reason_text": "Security Issue", "closed_date": "2021-01-30"}

requests: list = []


def handler(request: httpx.Request) -> httpx.Response:
    requests.append(str(request.url))
    url = str(request.url)
    host, path = request.url.host, request.url.path
    if host == "wp-packages.org":
        if path == "/p2/wp-plugin/akismet.json":
            return httpx.Response(200, json=WPP_AKISMET)
        if path == "/p2/wp-theme/twentytwentyfour.json":
            return httpx.Response(200, json=WPP_THEME)
        if path == "/p2/wp-plugin/weird.json":
            return httpx.Response(200, text="<html>maintenance</html>")
        return httpx.Response(404)
    if host == "api.wordpress.org":
        if "query_plugins" in url:
            return httpx.Response(200, json={"plugins": [{"slug": "akismet", "name": "Akismet", "version": "5.7.2"}]})
        if "query_themes" in url:
            return httpx.Response(500)
        if "request%5Bslug%5D=akismet&" in url or "request[slug]=akismet&" in url:
            return httpx.Response(200, json=WP_AKISMET)
        if "display-widgets" in url:
            return httpx.Response(404, json=CLOSED)
        return httpx.Response(404, json={"error": "Plugin not found."})
    return httpx.Response(599)


@pytest.fixture(autouse=True)
def mock_http(monkeypatch):
    requests.clear()
    monkeypatch.setattr(
        S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler), headers=S.HTTP_HEADERS)
    )


async def test_latest_skips_prereleases():
    r = json.loads(await S.wpackagist_get_latest_version("akismet"))
    assert r["package"] == "wpackagist-plugin/akismet"
    assert r["latest_version"] == "5.7.2"
    assert r["latest_released"] == "2026-12-08 11:33am GMT"
    assert r["latest_prerelease"] == "5.8-beta1"
    assert "trunk" not in r["recent_versions"]


async def test_wp_packages_by_full_name():
    r = json.loads(await S.wpackagist_get_latest_version("wp-theme/twentytwentyfour"))
    assert r["registry"] == "wp-packages"
    assert r["package"] == "wp-theme/twentytwentyfour"
    assert r["latest_version"] == "1.6"
    assert r["latest_released"] == "unknown"


async def test_prefix_conflict_is_an_error():
    with pytest.raises(ToolError, match="registry"):
        await S.wpackagist_get_latest_version("wp-plugin/akismet", registry="wpackagist")


async def test_not_found_is_tool_error_with_registry_text():
    with pytest.raises(ToolError, match="wp-packages.org"):
        await S.wpackagist_get_latest_version("nope", registry="wp-packages")


async def test_closed_plugin():
    with pytest.raises(ToolError, match="CLOSED"):
        await S.wpackagist_get_latest_version("display-widgets")


async def test_non_json_upstream():
    with pytest.raises(ToolError, match="non-JSON"):
        await S.wpackagist_get_latest_version("wp-plugin/weird")


@pytest.mark.parametrize("bad", ["../etc", "a b", "wp-plugin/", "x?y=1", "%2e%2e"])
async def test_invalid_slug_rejected_without_request(bad):
    with pytest.raises(ToolError, match="Invalid slug"):
        await S.wpackagist_get_latest_version(bad)
    assert requests == []


async def test_all_versions_prerelease_flag():
    r = json.loads(await S.wpackagist_get_all_versions("akismet", include_prereleases=True))
    assert [v["version"] for v in r["versions"]] == ["5.8-beta1", "5.7.2", "5.7.1"]
    assert r["versions"][0]["prerelease"] is True


async def test_bulk_dedup_and_mixed_registries():
    r = json.loads(await S.wpackagist_bulk_latest_versions(["akismet", "AKISMET", "wp-plugin/akismet", "../x"]))
    assert set(r["results"]) == {"wpackagist-plugin/akismet", "wp-plugin/akismet", "../x"}
    assert r["duplicates_ignored"] == ["AKISMET"]
    assert "error" in r["results"]["../x"]


async def test_check_updates_parsing():
    r = json.loads(await S.wpackagist_check_updates(
        ["wp-plugin/akismet:5.7.2", "theme:twentytwentyfour:1.5"], registry="wp-packages"
    ))
    p = r["packages"]
    assert p["wp-plugin/akismet"]["status"] == "up to date"
    assert p["wp-theme/twentytwentyfour"]["update_available"] is True


async def test_check_updates_same_package_two_versions():
    r = json.loads(await S.wpackagist_check_updates(["akismet:5.6", "akismet:5.7.2"]))
    assert set(r["packages"]) == {"wpackagist-plugin/akismet:5.6", "wpackagist-plugin/akismet:5.7.2"}
    assert len([u for u in requests if "akismet" in u]) == 1


async def test_search_partial_failure():
    r = json.loads(await S.wpackagist_search("akismet", registry="wp-packages"))
    assert r["results"][0]["composer_require"] == "wp-plugin/akismet"
    assert r["errors"]


async def test_composer_json_both_registries():
    cj = json.dumps({
        "name": "acme/site",
        "require": {
            "wp-plugin/akismet": "^5.0",
            "wpackagist-plugin/akismet": "5.6",
            "wpackagist-plugin/display-widgets": "*",
            "roots/wordpress": "^6.0",
        },
        "require-dev": {"wp-theme/twentytwentyfour": "^1.0"},
    })
    r = json.loads(await S.wpackagist_parse_composer_json(cj, include_dev=True))
    p, s = r["packages"], r["summary"]
    assert s["total_wordpress_deps"] == 4
    assert s["by_registry"] == {"wpackagist": 2, "wp-packages": 2}
    assert p["wp-plugin/akismet"]["constraint_allows_latest"] is True
    assert p["wp-plugin/akismet"]["update_available"] is True
    assert p["wpackagist-plugin/akismet"]["constraint_allows_latest"] is False
    assert "CLOSED" in p["wpackagist-plugin/display-widgets"]["error"]
    assert p["wp-theme/twentytwentyfour"]["source"] == "require-dev"


@pytest.mark.parametrize("doc", ['{"require": []}', '{"require": null}', '{"require": {"wp-plugin/akismet": {"v": 1}}}'])
async def test_composer_json_odd_shapes_do_not_crash(doc):
    json.loads(await S.wpackagist_parse_composer_json(doc))


async def test_composer_json_invalid():
    with pytest.raises(ToolError):
        await S.wpackagist_parse_composer_json("{nope")


async def test_check_updates_type_prefix_with_digit_slug():
    r = json.loads(await S.wpackagist_check_updates(["plugin:akismet", "plugin:akismet:5.6"]))
    # 'plugin:akismet' must not be parsed as slug 'plugin' + version 'akismet'
    assert all(k.startswith("wpackagist-plugin/akismet") for k in r["packages"])
    assert S.resolve_package("plugin:404page", None, None) == ("wpackagist", "plugin", "404page")


async def test_composer_json_require_and_dev_collision():
    cj = json.dumps({
        "require": {"wpackagist-plugin/akismet": "^5.0"},
        "require-dev": {"wpackagist-plugin/akismet": "dev-trunk"},
    })
    r = json.loads(await S.wpackagist_parse_composer_json(cj, include_dev=True))
    assert set(r["packages"]) == {"wpackagist-plugin/akismet (require)", "wpackagist-plugin/akismet (require-dev)"}
    assert "dev branch" in r["packages"]["wpackagist-plugin/akismet (require-dev)"]["status"]
    assert len([u for u in requests if "akismet" in u]) == 1


async def test_composer_json_status_and_counts():
    cj = json.dumps({"require": {
        "wp-plugin/akismet": "4.0 - 5.0",       # excludes 5.7.2
        "wpackagist-plugin/akismet": "^9.0",    # above latest
    }})
    r = json.loads(await S.wpackagist_parse_composer_json(cj))
    p, s = r["packages"], r["summary"]
    assert p["wp-plugin/akismet"]["constraint_allows_latest"] is False
    assert "OUTSIDE" in p["wp-plugin/akismet"]["status"]
    assert s["up_to_date"] == 0 and s["outside_constraint"] == 2


async def test_retry_on_429(monkeypatch):
    calls = {"n": 0}

    def flaky(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json=WPP_AKISMET)

    monkeypatch.setattr(S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(flaky)))
    r = json.loads(await S.wpackagist_get_latest_version("wp-plugin/akismet"))
    assert r["latest_version"] == "5.7.2" and calls["n"] == 2


async def test_search_unescapes_html(monkeypatch):
    def h(request):
        return httpx.Response(200, json={"plugins": [{"slug": "x", "name": "Yoast SEO &#8211; A &amp; B"}]})

    monkeypatch.setattr(S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(h)))
    r = json.loads(await S.wpackagist_search("seo", package_type="plugin"))
    assert r["results"][0]["name"] == "Yoast SEO \u2013 A & B"


def test_bad_log_level_falls_back(monkeypatch):
    monkeypatch.setenv("WPACKAGIST_MCP_LOG_LEVEL", "verbose")
    assert S._log_level() == "WARNING"
    monkeypatch.setenv("WPACKAGIST_MCP_LOG_LEVEL", "warn")
    assert S._log_level() == "WARNING"
