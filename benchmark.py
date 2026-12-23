"""
Live smoke test + latency benchmark against wordpress.org, wpackagist.org and wp-packages.org.

Usage:
    uv run python benchmark.py        # exits non-zero if any check fails

The offline unit tests live in tests/ (run with: uv run pytest).
"""

import asyncio
import json
import tempfile
from pathlib import Path
import sys
import time

from mcp.server.fastmcp.exceptions import ToolError

from wpackagist_mcp import server as S

COMPOSER = json.dumps({
    "name": "demo/bedrock",
    "require": {
        "wpackagist-plugin/akismet": "^5.0",
        "wpackagist-plugin/classic-editor": "1.6",
        "wp-plugin/woocommerce": "^9.0",
        "wp-theme/twentytwentyfour": "^1.0",
        "roots/wordpress": "^6.7",
    },
})


def _latest(r):
    return json.loads(r)["latest_version"]


CHECKS = [
    ("latest akismet (wpackagist)", lambda: S.wpackagist_get_latest_version("akismet"), _latest),
    ("latest akismet (wp-packages)", lambda: S.wpackagist_get_latest_version("wp-plugin/akismet"), _latest),
    ("latest theme (wp-packages)", lambda: S.wpackagist_get_latest_version("twentytwentyfour", "theme", "wp-packages"), _latest),
    ("jetpack latest is stable", lambda: S.wpackagist_get_latest_version("jetpack"),
     lambda r: (_latest(r), "-" not in _latest(r) or (_ for _ in ()).throw(AssertionError("pre-release reported")))[0]),
    ("all versions woocommerce", lambda: S.wpackagist_get_all_versions("woocommerce", limit=5),
     lambda r: f"{json.loads(r)['total']} stable"),
    ("bulk (mixed registries)", lambda: S.wpackagist_bulk_latest_versions(
        ["akismet", "wp-plugin/jetpack", "theme:twentytwentyfour", "wp-theme/astra"]),
     lambda r: ", ".join(f"{k}={v.get('latest_version', v.get('error'))}" for k, v in json.loads(r)["results"].items())),
    ("search 'cache'", lambda: S.wpackagist_search("cache", per_page=3, registry="wp-packages"),
     lambda r: f"{json.loads(r)['count']} results"),
    ("check updates", lambda: S.wpackagist_check_updates(["akismet:5.0", "wp-plugin/akismet:5.0"]),
     lambda r: json.dumps(json.loads(r)["summary"])),
    ("composer.json (both registries)", lambda: S.wpackagist_parse_composer_json(COMPOSER),
     lambda r: json.dumps(json.loads(r)["summary"]["by_registry"])),
    ("known vulnerabilities", lambda: S.wpackagist_check_vulnerabilities(["wp-file-manager:6.8", "wp-file-manager:6.9"]),
     lambda r: check_file_manager(json.loads(r)["packages"])),
    ("audit project (composer.lock)", lambda: audit_project(),
     lambda r: json.loads(r)["packages"]["wp-plugin/woocommerce"]["status"]),
]


def check_file_manager(p):
    """CVE-2020-25213 (fixed in 6.9) must be reported for 6.8 and not for 6.9."""
    def cves(v):
        return [x["cve"] for x in p[f"plugin/wp-file-manager:{v}"]["security"].get("vulnerabilities", [])]
    assert "CVE-2020-25213" in cves("6.8") and "CVE-2020-25213" not in cves("6.9"), p
    return "CVE-2020-25213 found in 6.8, not in 6.9"


async def audit_project():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "composer.json").write_text('{"require": {"wp-plugin/woocommerce": "^9.1"}}')
        Path(d, "composer.lock").write_text(
            '{"packages": [{"name": "wp-plugin/woocommerce", "version": "9.1.0"}]}')
        return await S.wpackagist_audit_project(d)


async def expect_error(name, coro_fn, needle):
    try:
        await coro_fn()
    except ToolError as e:
        if needle in str(e):
            return f"ToolError: {str(e)[:70]}"
        raise AssertionError(f"wrong error: {e}")
    raise AssertionError("expected ToolError")


ERROR_CHECKS = [
    ("unknown plugin -> error", lambda: S.wpackagist_get_latest_version("zzz-no-such-plugin-zzz"), "not found"),
    ("unknown on wp-packages -> error", lambda: S.wpackagist_get_latest_version("wp-plugin/zzz-no-such-plugin-zzz"), "wp-packages.org"),
    ("closed plugin -> error", lambda: S.wpackagist_get_latest_version("display-widgets"), "CLOSED"),
]


async def main() -> int:
    failures = 0
    print("Live checks\n" + "-" * 60)
    for name, fn, show in CHECKS:
        t = time.perf_counter()
        try:
            detail = show(await fn())
            status = "PASS"
        except Exception as e:  # noqa: BLE001
            detail, status = f"{type(e).__name__}: {e}", "FAIL"
            failures += 1
        print(f"{status}  {(time.perf_counter() - t) * 1000:6.0f} ms  {name}\n                 {detail}")
    for name, fn, needle in ERROR_CHECKS:
        t = time.perf_counter()
        try:
            detail, status = await expect_error(name, fn, needle), "PASS"
        except Exception as e:  # noqa: BLE001
            detail, status = str(e), "FAIL"
            failures += 1
        print(f"{status}  {(time.perf_counter() - t) * 1000:6.0f} ms  {name}\n                 {detail}")
    total = len(CHECKS) + len(ERROR_CHECKS)
    print("-" * 60 + f"\n{total - failures}/{total} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
