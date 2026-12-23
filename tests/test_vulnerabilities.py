"""Vulnerability matching and reporting (HTTP mocked)."""

import json
from datetime import date

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from wpackagist_mcp import server as S
from wpackagist_mcp import vulnerabilities as V


def op(max_v=None, max_op=None, min_v=None, min_op=None, unfixed="0"):
    return {"min_version": min_v, "min_operator": min_op, "max_version": max_v, "max_operator": max_op,
            "unfixed": unfixed, "closed": "0"}


def record(operator, cve="CVE-2024-11111", severity="high", score="8.1", kev=False, title="Bad &#8211; thing"):
    return {
        "name": "X [x]", "operator": operator,
        "source": [{"id": cve, "name": cve, "link": f"https://www.cve.org/CVERecord?id={cve}"},
                   {"id": "abc", "name": title, "link": "https://example.com/abc"}],
        "impact": {"cvss3": {"severity": severity, "score": score}, "ssvc": {"kev": kev}},
    }


@pytest.mark.parametrize("version,operator,expected", [
    ("6.3.9", op("6.4", "lt"), True),
    ("6.4", op("6.4", "lt"), False),
    ("6.4.0", op("6.4", "lt"), False),
    ("6.4-beta1", op("6.4", "lt"), True),
    ("9.1.1.1", op("9.1.1.1", "le", "9.0.0", "ge"), True),
    ("9.1.2", op("9.1.1.1", "le", "9.0.0", "ge"), False),
    ("8.9", op("9.1.1.1", "le", "9.0.0", "ge"), False),
    ("7.1.0", op("7.1.0", "eq"), True),
    ("7.1.1", op("7.1.0", "eq"), False),
    ("9.0", op(None, None, "9.0", "gt"), False),
    ("1.0", op(), True),                                 # no bounds: every version
    ("4.6", op("4.6", "le", unfixed="1"), True),
    ("4.7", op("4.6", "le", unfixed="1"), None),         # newer than the record, never marked fixed
    ("1.0", op("4.6", "le", "2.0", "ge", unfixed="1"), False),
    ("4.6", op("4.6", "lt", unfixed="1"), None),
    # the parser drops these endings, so equal-looking versions can't be judged
    ("1.2.3", op("1.2.3-1", "lt"), None),
    ("1.2.3.4.3", op("1.2.3.4.5", "lt"), None),
    ("5.3.1", op("5.3.1a", "lt"), None),
    ("5.3.1a", op("5.3.1", "le"), None),
    ("5.3.2", op("5.3.1a", "lt"), False),
    ("5.3.0", op("5.3.1a", "lt"), True),
    ("2.0-rc.1", op("2.0", "lt"), True),
    ("1.0", op("banana", "lt"), None),
    ("1.0", op("2.0", "weird"), None),
    ("1.0", op("2.0", None), None),
    ("1.0", None, None),
])
def test_affects(version, operator, expected):
    assert V.affects(version, operator) is expected


def test_assess_never_says_none_when_unsure():
    named = {"name": "X"}
    assert V.assess({**named, "vulnerability": None}, "1.0")["status"] == "none_known"
    assert V.assess({"name": None, "vulnerability": None}, "1.0")["status"] == "unknown"
    for bad in (None, [], {**named, "vulnerability": "x"}, {**named, "vulnerability": [1]}):
        assert V.assess(bad, "1.0")["status"] == "unknown"
    assert V.assess({**named, "vulnerability": None}, "latest")["status"] == "unknown"
    assert V.assess({**named, "vulnerability": [{}]}, "1.0")["status"] == "unconfirmed"
    assert V.assess_core({"core": "9.9", "vulnerability": None}, "6.7.1")["status"] == "unknown"


def test_assess_order_dedupe_and_limit():
    recs = [record(op("9", "lt"), cve=f"CVE-2024-{10000 + i}", severity="low", score="2.0") for i in range(8)]
    recs += [recs[0], record(op("9", "lt"), cve="CVE-2024-20000", severity="medium", score="5", kev=True),
             record(op("9", "lt"), cve="CVE-2024-30000", severity="critical", score="9.8")]
    r = V.assess({"name": "X", "vulnerability": recs}, "1.0")
    assert r["count"] == 10 and len(r["vulnerabilities"]) == V.MAX_LISTED and r["not_shown"] == 5
    assert [v["cve"] for v in r["vulnerabilities"][:2]] == ["CVE-2024-20000", "CVE-2024-30000"]
    assert r["highest_severity"] == "critical" and r["exploited_in_the_wild"] is True
    assert r["vulnerabilities"][0]["title"] == "Bad \u2013 thing"


@pytest.mark.parametrize("newest,latest,text", [
    ("2.0", "3.0", "composer update gives 2.0"),
    ("1.5", "3.0", "update to 3.0, which has none of these (widen"),
    ("1.0", "1.9", "no release is confirmed free"),
])
def test_fix_advice(newest, latest, text):
    r = V.assess({"name": "X", "vulnerability": [record(op("2.0", "lt"))]}, "1.0", newest, latest)
    assert text in r["fix"]


VULN = {
    "bad": {"name": "Bad", "vulnerability": [record(op("2.0", "lt"), severity="critical", score="9.8", kev=True)]},
    "good": {"name": "Good", "vulnerability": [record(op("1.0", "lt"))]},
    "gone": {"name": "Gone", "vulnerability": [record(op("9.0", "lt"))]},
    "new": {"name": None, "vulnerability": None},
}
STABLE: "dict | None" = {"6.7": "insecure", "7.1.3": "insecure", "7.1.5": "outdated", "7.2": "latest"}
calls: list = []


def handler(request: httpx.Request) -> httpx.Response:
    host, path, url = request.url.host, request.url.path, str(request.url)
    if host == "www.wpvulnerability.net":
        calls.append(path)
        kind, name = path.strip("/").split("/")
        if name == "down":
            return httpx.Response(500)
        if kind == "core":
            bad = [record(op(), title="Core bug")] if name == "7.1.3" else None
            return httpx.Response(200, json={"error": 0, "data": {"core": name, "vulnerability": bad}})
        return httpx.Response(200, json={"error": 0, "data": {kind: name, **VULN[name]}})
    if host == "repo.packagist.org":
        return httpx.Response(200, json={"packages": {"roots/wordpress": [{"version": "7.2"}, {"version": "7.1.5"}, {"version": "7.1.3"}]}})
    if "stable-check" in url:
        if STABLE is None:
            return httpx.Response(500)
        return httpx.Response(200, json=STABLE)
    if "version-check" in url:
        return httpx.Response(200, json={"offers": [{"version": "7.2", "php_version": "7.4"}]})
    if "gone" in url:
        return httpx.Response(404, json={"error": "closed", "reason_text": "Security Issue"})
    return httpx.Response(200, json={"slug": "x", "version": "2.0", "versions": {"1.0": "", "2.0": ""},
                                     "last_updated": "2026-12-01"})


@pytest.fixture(autouse=True)
def mock_http(monkeypatch):
    calls.clear()
    S._vuln_cache.clear()

    async def no_sleep(_, result=None):
        return result

    monkeypatch.setattr(S.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(S, "_today", lambda: date(2026, 12, 23))
    monkeypatch.setattr(S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    yield
    S._vuln_cache.clear()


def project(tmp_path, installed, core=None):
    pk = {f"wpackagist-plugin/{k}": v for k, v in installed.items()}
    pk.update({"roots/wordpress": core} if core else {})
    (tmp_path / "composer.json").write_text(json.dumps({"require": {k: "*" for k in pk}}))
    (tmp_path / "composer.lock").write_text(json.dumps({"packages": [{"name": k, "version": v} for k, v in pk.items()]}))
    return str(tmp_path)


async def test_audit_project_security(tmp_path):
    path = project(tmp_path, {"bad": "1.0", "good": "2.0", "gone": "1.0", "new": "2.0", "down": "2.0"}, core="7.1.3")
    r = json.loads(await S.wpackagist_audit_project(path))
    p = {k.split("/")[1]: v for k, v in r["packages"].items()}
    assert p["bad"]["status"].startswith("VULNERABLE (1 known, highest severity: critical, exploited in the wild)")
    assert p["bad"]["security"]["fix"].startswith("composer update gives 2.0")
    assert p["good"]["security"] == {"status": "none_known"} and p["good"]["status"] == "up to date"
    # a closed plugin has no version info any more, but its vulnerabilities still matter
    assert "CLOSED" in p["gone"]["error"] and p["gone"]["security"]["status"] == "vulnerable"
    assert p["new"]["security"]["status"] == "unknown"
    assert p["down"]["security"]["status"] == "unknown" and "500" in p["down"]["security"]["reason"]
    assert r["wordpress_core"]["security"]["status"] == "vulnerable"
    assert r["wordpress_core"]["security"]["fix"].startswith("update to 7.2")  # allowed by "*"
    s = r["summary"]
    assert (s["vulnerable"], s["vulnerability_unknown"], s["vulnerability_unconfirmed"]) == (3, 2, 0)
    assert "wpvulnerability.com" in r["security_source"]


async def test_audit_project_opt_out_and_no_lock(tmp_path):
    path = project(tmp_path, {"bad": "1.0"})
    r = json.loads(await S.wpackagist_audit_project(path, check_vulnerabilities=False))
    assert calls == [] and "vulnerable" not in r["summary"]
    (tmp_path / "composer.lock").unlink()
    r = json.loads(await S.wpackagist_audit_project(path))
    assert calls == [] and "vulnerabilities were not checked" in r["note"]


async def test_dev_versions_are_unknown(tmp_path):
    r = json.loads(await S.wpackagist_audit_project(project(tmp_path, {"bad": "dev-trunk"}, core="dev-main")))
    assert r["packages"]["wpackagist-plugin/bad"]["security"]["status"] == "unknown"
    assert r["wordpress_core"]["security"]["status"] == "unknown"


async def test_core_fix_prefers_own_branch_when_pinned(tmp_path):
    path = project(tmp_path, {"good": "2.0"}, core="7.1.3")
    doc = json.loads((tmp_path / "composer.json").read_text())
    doc["require"]["roots/wordpress"] = "7.1.3"
    (tmp_path / "composer.json").write_text(json.dumps(doc))
    r = json.loads(await S.wpackagist_audit_project(path))
    assert r["wordpress_core"]["security"]["fix"] == "update to 7.1.5, which has nothing listed (change the constraint first)"


def test_title_falls_back_to_description():
    rec = {"name": "7.1.3", "source": [{"id": "CVE-2026-1234", "name": "CVE-2026-1234", "description": "[en] A bad\nbug."}]}
    assert V._describe(rec)["title"] == "A bad bug."


async def test_check_vulnerabilities_tool():
    r = json.loads(await S.wpackagist_check_vulnerabilities(["bad:1.0", "wp-plugin/bad:2.0", "good", "../x:1"], "7.1.3"))
    p = r["packages"]
    assert p["plugin/bad:1.0"]["security"]["status"] == "vulnerable"
    assert p["plugin/bad:1.0"]["security"]["vulnerabilities"][0]["fixed_in"] == "2.0"
    assert p["plugin/bad:2.0"]["security"]["status"] == "none_known"
    assert "version" in p["good"]["error"] and "Invalid" in p["../x:1"]["error"]
    assert r["wordpress_core"]["security"]["status"] == "vulnerable"
    assert r["summary"] == {"vulnerable": 2, "vulnerability_unconfirmed": 0, "vulnerability_unknown": 0, "errors": 2}
    for args in (([], None), ([], "latest"), (["bad:1.0"], "dev-main")):
        with pytest.raises(ToolError):
            await S.wpackagist_check_vulnerabilities(*args)


async def test_results_are_cached_but_failures_are_not():
    for _ in range(2):
        await S.wpackagist_check_vulnerabilities(["bad:1.0", "bad:2.0", "down:1.0"])
    assert calls.count("/plugin/bad/") == 1
    assert calls.count("/plugin/down/") == 4  # one retry per call


async def test_answer_for_another_plugin_is_rejected(monkeypatch):
    wrong = lambda r: httpx.Response(200, json={"error": 0, "data": {"plugin": "other", "name": "Other", "vulnerability": None}})  # noqa: E731
    monkeypatch.setattr(S, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(wrong)))
    r = json.loads(await S.wpackagist_check_vulnerabilities(["bad:1.0"]))
    assert r["packages"]["plugin/bad:1.0"]["security"]["status"] == "unknown"


def test_unconfirmed_records_are_not_hidden_by_confirmed_ones():
    recs = [record(op("2.0", "lt"), severity="low", score="2"),
            record(op("0.9", "le", unfixed="1"), cve="CVE-2024-22222", severity="critical", score="9.8")]
    r = V.assess({"name": "X", "vulnerability": recs}, "1.0", None, "2.0")
    assert r["status"] == "vulnerable" and r["count"] == 1
    assert r["unconfirmed_count"] == 1 and r["unconfirmed"][0]["cve"] == "CVE-2024-22222"
    assert "no release is confirmed free" in r["fix"]


async def core_security(version):
    r = json.loads(await S.wpackagist_check_vulnerabilities([], version))
    return r["wordpress_core"]["security"]["status"]


async def test_core_version_forms_and_unlisted_versions(monkeypatch):
    assert await core_security("7.1.3") == "vulnerable"
    assert await core_security("7.2.0") == "none_known"      # johnpbloch/wordpress style
    assert "/core/7.2/" in calls and "/core/7.2.0/" not in calls
    assert await core_security("6.7.0") == "unconfirmed"     # not in the database, insecure on wordpress.org
    assert await core_security("99.9") == "unknown"
    assert await core_security("7.3-RC1") == "unknown"
    S._vuln_cache.clear()
    monkeypatch.setitem(globals(), "STABLE", None)
    assert await core_security("7.2") == "unknown"
