"""
wpackagist-mcp: an MCP server for WordPress plugin and theme versions.

Supports two Composer registries:

* wpackagist.org  -> package names ``wpackagist-plugin/<slug>``, ``wpackagist-theme/<slug>``
  (version data comes from the WordPress.org Plugin/Theme API, which wpackagist mirrors)
* wp-packages.org -> package names ``wp-plugin/<slug>``, ``wp-theme/<slug>``
  (version data comes from its Composer v2 metadata, ``/p2/wp-plugin/<slug>.json``)
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import re
import time
from datetime import date
from pathlib import Path
from typing import Annotated, Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import quote

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field

from . import __version__, vulnerabilities as vulns
from .versions import (
    MAX_CONSTRAINT_LEN,
    constraint_lower_bound,
    is_prerelease,
    parse_constraint,
    parse_version,
    satisfies,
    sort_versions,
    version_gt,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

WPACKAGIST_BASE = "https://wpackagist.org"
WP_PACKAGES_BASE = "https://wp-packages.org"
WORDPRESS_API_BASE = "https://api.wordpress.org"
WPVULNERABILITY_BASE = "https://www.wpvulnerability.net"
PACKAGIST_REPO_BASE = "https://repo.packagist.org"
PROJECT_URL = "https://github.com/thamesdevltd/wpackagist-mcp"

HTTP_TIMEOUT = 20.0
COMPARE_TIMEOUT = 8.0  # best-effort wordpress.org comparison for wp-packages.org
HTTP_HEADERS = {
    "User-Agent": f"wpackagist-mcp/{__version__} (+{PROJECT_URL})",
    "Accept": "application/json",
}
MAX_CONCURRENCY = 8
MAX_BULK = 20
MAX_COMPOSER_DEPS = 200
MAX_COMPOSER_JSON_CHARS = 500_000
MAX_COMPOSER_FILE_BYTES = 20_000_000

Registry = Literal["wpackagist", "wp-packages"]
PackageType = Literal["plugin", "theme"]

VENDORS: Dict[Tuple[str, str], str] = {
    ("wpackagist", "plugin"): "wpackagist-plugin",
    ("wpackagist", "theme"): "wpackagist-theme",
    ("wp-packages", "plugin"): "wp-plugin",
    ("wp-packages", "theme"): "wp-theme",
}
# WordPress core packages on packagist.org. Metapackages first: when several are locked, the
# first match is the one a project requires directly.
CORE_PACKAGES = (
    "roots/wordpress",
    "johnpbloch/wordpress",
    "roots/wordpress-full",
    "roots/wordpress-no-content",
    "johnpbloch/wordpress-core",
)
STALE_YEARS = 2
VULN_CACHE_SECONDS = 3600  # what the API's own Cache-Control asks for
VULN_CACHE_ENTRIES = 1000
VULN_SOURCE = (
    "Vulnerability data from WPVulnerability (wpvulnerability.com). 'none_known' means nothing is "
    "listed, not that the package is safe."
)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------


def _log_level() -> str:
    lvl = os.environ.get("WPACKAGIST_MCP_LOG_LEVEL", "WARNING").strip().upper()
    lvl = {"WARN": "WARNING", "FATAL": "CRITICAL"}.get(lvl, lvl)
    return lvl if lvl in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL") else "WARNING"


mcp = FastMCP(
    "wpackagist-mcp",
    instructions=(
        "Look up WordPress plugin/theme versions for Composer projects (e.g. Roots Bedrock). "
        "Two registries are supported: 'wpackagist' (wpackagist.org, names like "
        "wpackagist-plugin/akismet) and 'wp-packages' (wp-packages.org, names like "
        "wp-plugin/akismet). Full package names select the registry automatically; "
        "otherwise pass registry. To audit a project on this machine, use wpackagist_audit_project "
        "with its path: it reads composer.json and composer.lock itself, so it knows the exact "
        "installed versions, and it checks them for known vulnerabilities. Use wpackagist_parse_composer_json only for pasted composer.json text."
    ),
    log_level=_log_level(),  # type: ignore[arg-type]
)
try:  # report our own version in serverInfo instead of the SDK's
    mcp._mcp_server.version = __version__  # type: ignore[attr-defined]
except Exception:  # pragma: no cover
    pass

_READ_ONLY = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PackageError(Exception):
    """A per-package failure with a user-facing message."""


class NotFoundError(PackageError):
    """The registry doesn't have the package."""


class ClosedError(PackageError):
    """wordpress.org closed the plugin."""


def _registry_label(registry: str) -> str:
    return "wp-packages.org" if registry == "wp-packages" else "wordpress.org (via wpackagist.org)"


def _error_text(e: Exception) -> str:
    if isinstance(e, PackageError):
        return str(e)
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        if code == 429:
            return "Rate limited by upstream (429). Wait a moment and retry."
        return f"Upstream returned HTTP {code}."
    if isinstance(e, httpx.TimeoutException):
        return "Upstream request timed out. Try again shortly."
    if isinstance(e, httpx.RequestError):
        return f"Network error: {e}"
    return f"Unexpected error: {type(e).__name__}: {e}"


# ---------------------------------------------------------------------------
# Package name parsing
# ---------------------------------------------------------------------------


def parse_package_name(entry: str) -> Tuple[Optional[str], Optional[str], str]:
    """
    Split a package reference into (registry, package_type, slug).

    Accepts 'wpackagist-plugin/x', 'wpackagist-theme/x', 'wp-plugin/x', 'wp-theme/x',
    'plugin:x', 'theme:x' and bare 'x'. registry/package_type are None when not implied.
    """
    entry = entry.strip().lower()
    for (registry, pkg_type), vendor in VENDORS.items():
        if entry.startswith(vendor + "/"):
            return registry, pkg_type, entry[len(vendor) + 1:]
    for pkg_type in ("plugin", "theme"):
        if entry.startswith(pkg_type + ":"):
            return None, pkg_type, entry[len(pkg_type) + 1:]
    return None, None, entry


def _check_slug(slug: str) -> str:
    if not _SLUG_RE.match(slug):
        raise PackageError(
            f"Invalid slug {slug!r}: WordPress slugs use lowercase letters, digits and hyphens."
        )
    return slug


def resolve_package(
    slug: str, package_type: Optional[str], registry: Optional[str]
) -> Tuple[str, str, str]:
    """
    Resolve (registry, package_type, slug). A full package name in slug wins over the
    defaults; an explicit argument that contradicts the prefix is an error.
    """
    p_registry, p_type, bare = parse_package_name(slug)
    if p_registry and registry and registry != p_registry:
        raise PackageError(
            f"'{slug}' is a {p_registry} package name but registry={registry!r} was given."
        )
    if p_type and package_type and package_type != p_type:
        raise PackageError(f"'{slug}' is a {p_type} but package_type={package_type!r} was given.")
    return (
        p_registry or registry or "wpackagist",
        p_type or package_type or "plugin",
        _check_slug(bare),
    )


def package_name(registry: str, pkg_type: str, slug: str) -> str:
    return f"{VENDORS[(registry, pkg_type)]}/{slug}"


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------

_semaphores: "Dict[int, asyncio.Semaphore]" = {}


def _sem() -> asyncio.Semaphore:
    """One concurrency limiter per event loop, shared by every tool call on it."""
    loop_id = id(asyncio.get_running_loop())
    if loop_id not in _semaphores:
        _semaphores.clear()  # a new loop means the old one is gone
        _semaphores[loop_id] = asyncio.Semaphore(MAX_CONCURRENCY)
    return _semaphores[loop_id]


def new_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=HTTP_TIMEOUT, headers=HTTP_HEADERS, follow_redirects=True)


RETRY_STATUSES = {429, 500, 502, 503, 504}
RETRIES = 2


async def get_with_retry(
    client: httpx.AsyncClient, url: str, retries: int = RETRIES, timeout: float = HTTP_TIMEOUT
) -> httpx.Response:
    """GET under the concurrency limit, retrying 429/5xx and transport errors with backoff."""
    for attempt in range(retries + 1):
        try:
            async with _sem():
                resp = await client.get(url, timeout=timeout)
        except httpx.TransportError:
            if attempt == retries:
                raise
            await asyncio.sleep(0.5 * 2**attempt)
            continue
        if resp.status_code not in RETRY_STATUSES or attempt == retries:
            return resp
        retry_after = resp.headers.get("Retry-After", "")
        delay = float(retry_after) if retry_after.isdigit() else 0.5 * 2**attempt
        await asyncio.sleep(min(delay, 5.0))
    raise AssertionError("unreachable")  # pragma: no cover


def _json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        raise PackageError(f"Upstream returned a non-JSON response (HTTP {resp.status_code}).")


def _wp_api_url(pkg_type: str, slug: str) -> str:
    kind = "plugins" if pkg_type == "plugin" else "themes"
    action = "plugin_information" if pkg_type == "plugin" else "theme_information"
    return (
        f"{WORDPRESS_API_BASE}/{kind}/info/1.2/?action={action}&request[slug]={quote(slug, safe='')}"
        "&request[fields][versions]=1&request[fields][last_updated]=1"
    )


def _wp_packages_url(pkg_type: str, slug: str) -> str:
    return f"{WP_PACKAGES_BASE}/p2/wp-{pkg_type}/{quote(slug, safe='')}.json"


def registry_url(registry: str, pkg_type: str, slug: str) -> str:
    if registry == "wp-packages":
        return f"{WP_PACKAGES_BASE}/packages/wp-{pkg_type}/{quote(slug, safe='')}"
    return f"{WPACKAGIST_BASE}/search?q={quote(slug, safe='')}&type={pkg_type}"


def _closed_text(name: str, body: Dict[str, Any]) -> str:
    reason = body.get("reason_text") or body.get("reason") or "unspecified reason"
    closed = body.get("closed_date", "unknown date")
    return (
        f"{name} has been CLOSED on wordpress.org ({reason}, since {closed}) "
        "and receives no updates. Consider replacing it."
    )


def _version_or_none(v: Any) -> Optional[str]:
    """wordpress.org sends false (or '') for requirements the author didn't fill in."""
    return v if isinstance(v, str) and parse_version(v) else None


def _parse_wporg(name: str, resp: httpx.Response) -> Dict[str, Any]:
    """Parse a wordpress.org info response. Raises ClosedError / NotFoundError / httpx errors."""
    if resp.status_code == 404:
        body = None
        try:
            body = resp.json()
        except ValueError:
            pass
        if isinstance(body, dict) and body.get("error") == "closed":
            raise ClosedError(_closed_text(name, body))
        raise NotFoundError(f"{name} not found on wordpress.org. Check the slug is correct and it is public.")
    resp.raise_for_status()
    data = _json(resp)
    if not isinstance(data, dict) or "slug" not in data:
        raise NotFoundError(f"{name} not found on wordpress.org.")
    raw = data.get("versions") or {}
    versions = {
        v: {"download_url": url}
        for v, url in (raw.items() if isinstance(raw, dict) else [])
        if v != "trunk"
    }
    api_latest = data.get("version") if isinstance(data.get("version"), str) else None
    if api_latest and api_latest not in versions and data.get("download_link"):
        versions[api_latest] = {"download_url": data["download_link"]}
    return {
        "versions": versions,
        "latest_time": data.get("last_updated"),
        "api_latest": api_latest,
        "requirements": {
            "version": api_latest,
            "php": _version_or_none(data.get("requires_php")),
            "wordpress": _version_or_none(data.get("requires")),
            "tested_up_to": _version_or_none(data.get("tested")),
        },
        "notes": [],
    }


def _parse_wp_packages(name: str, resp: httpx.Response) -> Dict[str, Dict[str, str]]:
    """Parse wp-packages.org Composer metadata into {version: {"download_url": str}}."""
    if resp.status_code == 404:
        raise NotFoundError(
            f"{name} not found on wp-packages.org. Check the slug, and that it is listed on wordpress.org."
        )
    resp.raise_for_status()
    data = _json(resp)
    packages = data.get("packages") if isinstance(data, dict) else None
    entries = packages.get(name) if isinstance(packages, dict) else None
    if not isinstance(entries, list):
        raise PackageError(f"wp-packages.org returned unexpected metadata for {name}.")
    return {
        e["version"]: {"download_url": (e.get("dist") or {}).get("url", "")}
        for e in entries
        if isinstance(e, dict) and isinstance(e.get("version"), str)
    }


async def fetch_package(
    client: httpx.AsyncClient, registry: str, pkg_type: str, slug: str
) -> Dict[str, Any]:
    """
    Fetch one package. Returns:
        {"versions": {ver: {"download_url": str}}, "latest_time": str|None,
         "api_latest": str|None (the version wordpress.org declares stable),
         "requirements": dict|None (PHP/WordPress needs of api_latest), "notes": [str]}
    Raises PackageError / httpx errors.
    """
    name = package_name(registry, pkg_type, slug)
    if registry != "wp-packages":  # wordpress.org API: the data wpackagist.org serves
        return _parse_wporg(name, await get_with_retry(client, _wp_api_url(pkg_type, slug)))

    # wp-packages.org can lag behind wordpress.org (e.g. plugins that don't tag every release)
    # and doesn't say when a plugin was closed, so compare with wordpress.org. That lookup is
    # best effort: its failure is reported, but never fails the package.
    primary, check = await asyncio.gather(
        get_with_retry(client, _wp_packages_url(pkg_type, slug)),
        get_with_retry(client, _wp_api_url(pkg_type, slug), retries=1, timeout=COMPARE_TIMEOUT),
        return_exceptions=True,
    )
    if isinstance(primary, BaseException):
        raise primary
    wporg: Optional[Dict[str, Any]] = None
    problem: Optional[Exception] = None
    try:
        if isinstance(check, BaseException):
            raise check
        wporg = _parse_wporg(name, check)
    except Exception as e:
        problem = e

    try:
        versions = _parse_wp_packages(name, primary)
    except NotFoundError:
        if isinstance(problem, ClosedError):
            raise problem
        if wporg:
            raise PackageError(
                f"{name} is not on wp-packages.org, but wordpress.org has it "
                f"(version {wporg['api_latest'] or 'unknown'}). "
                f"Try {package_name('wpackagist', pkg_type, slug)}."
            )
        raise

    notes: List[str] = []
    if isinstance(problem, ClosedError):
        notes.append(str(problem))
    elif problem is not None and not isinstance(problem, NotFoundError):
        notes.append(
            "Could not compare with wordpress.org, so a newer release there may be missing "
            f"from this result: {_error_text(problem)}"
        )
    # The mirror's own 'time' is its import time, so the release date comes from wordpress.org.
    return {
        "versions": versions,
        "latest_time": wporg["latest_time"] if wporg else None,
        "api_latest": wporg["api_latest"] if wporg else None,
        "requirements": wporg["requirements"] if wporg else None,
        "notes": notes,
    }


async def fetch_core(client: httpx.AsyncClient, name: str) -> Dict[str, Any]:
    """Fetch a WordPress core package from packagist.org, in the same shape as fetch_package."""
    primary, check = await asyncio.gather(
        get_with_retry(client, f"{PACKAGIST_REPO_BASE}/p2/{name}.json"),
        get_with_retry(
            client, f"{WORDPRESS_API_BASE}/core/version-check/1.7/", retries=1, timeout=COMPARE_TIMEOUT
        ),
        return_exceptions=True,
    )
    if isinstance(primary, BaseException):
        raise primary
    primary.raise_for_status()
    data = _json(primary)
    packages = data.get("packages") if isinstance(data, dict) else None
    entries = packages.get(name) if isinstance(packages, dict) else None
    if not isinstance(entries, list):
        raise PackageError(f"packagist.org returned unexpected metadata for {name}.")
    versions = {
        e["version"]: {"download_url": ""}
        for e in entries
        if isinstance(e, dict) and isinstance(e.get("version"), str)
    }
    requirements = None  # best effort: the PHP version the current WordPress release needs
    try:
        if isinstance(check, BaseException):
            raise check
        offer = check.json()["offers"][0]
        requirements = {
            "version": offer["version"],
            "php": _version_or_none(offer.get("php_version")),
            "wordpress": None,
            "tested_up_to": None,
        }
    except Exception:
        pass
    return {
        "versions": versions, "latest_time": None, "api_latest": None,
        "requirements": requirements, "notes": [],
    }


_vuln_cache: Dict[str, Tuple[float, Any]] = {}


async def fetch_vulnerabilities(client: httpx.AsyncClient, path: str) -> Any:
    """Fetch one WPVulnerability 'data' object ('plugin/<slug>', 'theme/<slug>', 'core/<version>')."""
    hit = _vuln_cache.get(path)
    if hit and time.monotonic() - hit[0] < VULN_CACHE_SECONDS:
        return hit[1]
    kind, _, name = path.partition("/")
    if kind == "core":
        name = vulns.canonical_core(name)
    resp = await get_with_retry(client, f"{WPVULNERABILITY_BASE}/{kind}/{quote(name, safe='')}/", retries=1)
    resp.raise_for_status()
    body = _json(resp)
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict) or body.get("error") or data.get(kind) != name:
        raise PackageError("The vulnerability database returned an unexpected answer.")
    if kind == "core" and data.get("vulnerability") is None:
        # The database answers the same way for "nothing known" and "no such version".
        try:
            check = await get_with_retry(client, f"{WORDPRESS_API_BASE}/core/stable-check/1.0/", retries=1)
            check.raise_for_status()
            data = {**data, "release_status": check.json().get(name)}
        except Exception:
            return data  # reported as unknown, and not cached
    if len(_vuln_cache) >= VULN_CACHE_ENTRIES:
        _vuln_cache.clear()
    _vuln_cache[path] = (time.monotonic(), data)
    return data


async def _vulnerability_data(paths: List[str]) -> Dict[str, Any]:
    """Look up several paths; each value is a data object or an Exception."""
    unique = list(dict.fromkeys(paths))
    async with new_client() as client:
        found = await asyncio.gather(
            *[fetch_vulnerabilities(client, p) for p in unique], return_exceptions=True
        )
    return dict(zip(unique, found))


def _add_vulnerabilities(
    row: Dict[str, Any], data: Any, installed: Optional[str], core: bool = False
) -> None:
    """Attach the assessment to a report row, and put a known vulnerability first in its status."""
    if installed is None:
        result = vulns.unknown("The installed version is unknown.")
    elif _is_dev_version(installed):
        result = vulns.unknown("A dev branch is installed, so its version can't be compared.")
    elif isinstance(data, BaseException):
        result = vulns.unknown(f"Vulnerability lookup failed: {_error_text(data)}")  # type: ignore[arg-type]
    elif core:
        result = vulns.assess_core(data, installed)
    else:
        result = vulns.assess(data, installed, row.get("newest_in_constraint"), row.get("latest_version"))
    row["security"] = result
    if result["status"] == vulns.VULNERABLE:
        urgent = ", exploited in the wild" if result.get("exploited_in_the_wild") else ""
        n = result["count"]
        more = f", {result['unconfirmed_count']} more unconfirmed" if result.get("unconfirmed_count") else ""
        text = f"VULNERABLE ({n} known{more}, highest severity: {result['highest_severity']}{urgent})"
        row["status"] = f"{text}. {row['status']}" if row.get("status") else text


async def _add_core_fix(row: Dict[str, Any]) -> None:
    """For a vulnerable WordPress version, find the nearest newer release with nothing listed."""
    installed = row.get("installed_version")
    if row["security"]["status"] != vulns.VULNERABLE or not installed:
        return
    allowed = row.get("newest_in_constraint")
    options = [v for v in (allowed, row.get("newest_in_branch"), row.get("latest_version")) if v]
    options = [v for v in dict.fromkeys(options) if version_gt(v, installed)]
    data = await _vulnerability_data([f"core/{v}" for v in options])
    for v in options:
        if vulns.assess_core(data[f"core/{v}"], v)["status"] == vulns.NONE_KNOWN:
            row["security"]["fix"] = f"update to {v}, which has nothing listed" + (
                "" if v == allowed else " (change the constraint first)"
            )
            return


def _security_counts(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    found = [r["security"]["status"] for r in rows if "security" in r]
    return {
        "vulnerable": found.count(vulns.VULNERABLE),
        "vulnerability_unconfirmed": found.count(vulns.UNCONFIRMED),
        "vulnerability_unknown": found.count(vulns.UNKNOWN),
    }


def _today() -> date:
    return date.today()


def _stale_warning(last_updated: Any) -> Optional[str]:
    """wordpress.org dates look like '2026-12-08 11:33am GMT' (plugins) or '2026-12-16' (themes)."""
    try:
        day = date.fromisoformat(str(last_updated)[:10])
    except ValueError:
        return None
    if (_today() - day).days < STALE_YEARS * 365:
        return None
    return f"Not updated since {day} (over {STALE_YEARS} years): it may be abandoned."


def summarize(pkg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sort versions and pick the latest stable one: the version wordpress.org declares stable
    when the registry has it, otherwise the highest stable version in the registry.
    """
    ordered = sort_versions(list(pkg["versions"]))
    stable = [v for v in ordered if not is_prerelease(v)]
    latest = stable[0] if stable else None
    warnings = list(pkg["notes"])
    stale = _stale_warning(pkg["latest_time"])
    if stale:
        warnings.append(stale)
    behind = None

    declared = pkg["api_latest"]
    key = parse_version(declared) if declared else None
    released = False
    if latest and key and not is_prerelease(declared):
        match = declared if declared in stable else next((v for v in stable if parse_version(v) == key), None)
        if match:
            released = True
            if version_gt(latest, match):
                warnings.append(
                    f"{latest} is tagged but wordpress.org still declares {match} as the stable "
                    "release. Composer may install the newer tag if your constraint allows it."
                )
            latest = match
        elif version_gt(declared, latest):
            behind = declared
            warnings.append(
                f"wordpress.org has {declared}, but the newest version this registry offers is "
                f"{latest}. Composer cannot install {declared} from it; wpackagist.org may have it."
            )
    return {
        "ordered": ordered,
        "stable": stable,
        "latest": latest,
        "latest_prerelease": next((v for v in ordered if is_prerelease(v)), None)
        if ordered and is_prerelease(ordered[0])
        else None,
        "latest_released": pkg["latest_time"] if released else None,
        "behind": behind,
        "requirements": pkg["requirements"],
        "warnings": warnings,
    }


def _extras(info: Dict[str, Any]) -> Dict[str, Any]:
    """Fields that only appear when there is something to say."""
    out: Dict[str, Any] = {}
    if info["behind"]:
        out["wordpress_org_version"] = info["behind"]
    if info["warnings"]:
        out["warnings"] = info["warnings"]
    return out


# ---------------------------------------------------------------------------
# PHP / WordPress compatibility
# ---------------------------------------------------------------------------

_PLAIN_VERSION_RE = re.compile(r"={0,2}v?\d{1,9}(\.\d{1,9}){1,3}", re.IGNORECASE)


def _environment(
    data: Dict[str, Any], lock: Dict[str, Any], php_arg: Optional[str], wp_arg: Optional[str]
) -> Dict[str, Any]:
    """
    Work out the project's PHP and WordPress versions. '*_exact' is False when only a minimum
    is known (require.php '>=8.2'): the server may well run something newer.
    """
    def table(d: Any, key: str) -> Dict[str, Any]:
        value = d.get(key) if isinstance(d, dict) else None
        return value if isinstance(value, dict) else {}

    def first(options: List[Tuple[Any, str]]) -> Tuple[Optional[str], bool, Optional[str]]:
        """First usable (version or constraint, source) as (version, exact, source)."""
        for value, source in options:
            if not isinstance(value, str) or len(value) > MAX_CONSTRAINT_LEN:
                continue
            plain = "".join(value.split()) if value.lstrip().startswith("=") else value.strip()
            if _PLAIN_VERSION_RE.fullmatch(plain):
                return plain.lstrip("="), True, source
            lower = constraint_lower_bound(value)
            if lower:
                return lower, False, f"{source} ({value})"
        return None, False, None

    for arg, label in ((php_arg, "php_version"), (wp_arg, "wp_version")):
        if arg is not None and not parse_version(arg):
            raise ToolError(f"{label} must be a version number such as 8.2, not {arg!r}.")

    require = table(data, "require")
    core = _core_package(data, lock)
    php, php_exact, php_source = (php_arg, True, "php_version argument") if php_arg else first([
        (table(table(data, "config"), "platform").get("php"), "composer.json config.platform.php"),
        (table(lock, "platform-overrides").get("php"), "composer.lock platform-overrides"),
        (require.get("php"), "composer.json require.php"),
        (table(lock, "platform").get("php"), "composer.lock platform"),
    ])
    wp, wp_exact, wp_source = (wp_arg, True, "wp_version argument") if wp_arg else first(
        [] if core is None
        else [(core["installed"], f"composer.lock {core['package']}")] if core["installed"]
        else [(core["constraint"], f"composer.json {core['package']}")]
    )
    return {
        "php": php, "php_exact": php_exact, "php_source": php_source,
        "wordpress": wp, "wordpress_exact": wp_exact, "wordpress_source": wp_source,
    }


def _compatibility(req: Optional[Dict[str, Any]], env: Dict[str, Any], core: bool = False) -> Dict[str, Any]:
    """
    Compare a release's stated requirements with the project. compatible is True only when every
    stated requirement was checked and met, False when one certainly isn't, else None (unknown).
    """
    if not req:
        return {"compatible": None, "issues": ["Requirements could not be loaded."]}
    issues: List[str] = []
    results: List[Optional[bool]] = []
    checks = [("PHP", req["php"], "php")] + ([] if core else [("WordPress", req["wordpress"], "wordpress")])
    for label, need, key in checks:
        have = env[key]
        if need is None:
            continue
        if have is None:
            results.append(None)
            issues.append(f"needs {label} {need} or newer; the project's {label} version is unknown")
        elif not version_gt(need, have):
            results.append(True)
        elif env[f"{key}_exact"] and not need.startswith(have + "."):  # '8.2' may be 8.2.1
            results.append(False)
            issues.append(f"needs {label} {need} or newer; the project has {have}")
        else:
            results.append(None)
            arg = "php_version" if key == "php" else "wp_version"
            issues.append(
                f"needs {label} {need} or newer; the project allows {label} {have}. "
                f"Check the version the server runs, or pass {arg}"
            )
    compatible = False if False in results else None if None in results or not results else True
    if not results:
        issues.append("the author states no PHP" + ("" if core else " or WordPress") + " requirement")
    out: Dict[str, Any] = {"checked_version": req["version"], "compatible": compatible}
    if not core:
        tested, have = parse_version(req["tested_up_to"] or ""), parse_version(env["wordpress"] or "")
        ok = None
        if tested and have:  # 7.1.3 counts as tested when 'tested up to' is 7.1
            ok = have[0][:2] <= tested[0][:2]
            if not ok:
                issues.append(
                    f"only tested up to WordPress {req['tested_up_to']}; the project has {env['wordpress']}"
                )
        out["tested_with_your_wordpress"] = ok
    if issues:
        out["issues"] = issues
    return out


def _with_compatibility(row: Dict[str, Any], info: Dict[str, Any], env: Dict[str, Any], core: bool = False) -> Dict[str, Any]:
    """Add the compatibility result, and make sure 'update' advice never hides a problem."""
    compat = _compatibility(info["requirements"], env, core)
    row["compatibility"] = compat
    if row.get("update_available") and "status" in row and info["requirements"]:
        version = compat["checked_version"]
        if compat["compatible"] is False:
            row["status"] += f". NOT compatible: {version} {compat['issues'][0]}"
        elif compat["compatible"] is None and any("project allows" in i for i in compat["issues"]):
            row["status"] += f". First check compatibility: {version} {compat['issues'][0]}"
    return row


def _compat_counts(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    compat = [r["compatibility"] for r in rows if "compatibility" in r]
    return {
        "incompatible": sum(1 for c in compat if c["compatible"] is False),
        "maybe_incompatible": sum(
            1 for c in compat if c["compatible"] is None and any("project allows" in i for i in c.get("issues", []))
        ),
        "not_tested_with_your_wordpress": sum(1 for c in compat if c.get("tested_with_your_wordpress") is False),
    }


def _behind_status(info: Dict[str, Any]) -> str:
    return f"newest in this registry, but wordpress.org has {info['behind']}"


async def fetch_many(
    items: List[Tuple[str, str, str]],
) -> List[Any]:
    """Fetch (registry, type, slug) items concurrently; each result is a dict or an Exception."""
    async with new_client() as client:
        return await asyncio.gather(
            *[fetch_package(client, r, t, s) for r, t, s in items], return_exceptions=True
        )


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Shared parameter types
# ---------------------------------------------------------------------------

SlugArg = Annotated[
    str,
    Field(
        min_length=1,
        max_length=214,
        description=(
            "Plugin/theme slug ('woocommerce') or full package name "
            "('wpackagist-plugin/woocommerce', 'wp-theme/twentytwentyfour'). "
            "A full name sets registry and package_type automatically."
        ),
    ),
]
TypeArg = Annotated[
    Optional[PackageType],
    Field(description="'plugin' or 'theme'. Default: inferred from the name, else 'plugin'."),
]
RegistryArg = Annotated[
    Optional[Registry],
    Field(
        description=(
            "'wpackagist' (wpackagist.org, wpackagist-plugin/* names) or 'wp-packages' "
            "(wp-packages.org, wp-plugin/* names). Default: inferred from the name, else 'wpackagist'."
        )
    ),
]
PhpArg = Annotated[
    Optional[str],
    Field(max_length=32, description="PHP version the site runs, e.g. '8.2', to check compatibility"),
]
WpArg = Annotated[
    Optional[str],
    Field(max_length=32, description="WordPress version to check compatibility with, e.g. '7.1' (or one you plan to upgrade to)"),
]

# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool(
    name="wpackagist_get_latest_version",
    title="Latest version of a WordPress plugin or theme",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_get_latest_version(
    slug: SlugArg,
    package_type: TypeArg = None,
    registry: RegistryArg = None,
    limit: Annotated[int, Field(ge=1, le=50, description="Recent versions to list (1-50)")] = 10,
) -> str:
    """
    Get the latest STABLE version of a WordPress plugin or theme on wpackagist.org or
    wp-packages.org, plus recent versions and the Composer package name to require.
    Pre-releases (alpha/beta/RC) are never reported as latest; a newer pre-release is
    shown separately as latest_prerelease. Also shows the PHP and WordPress versions the
    release needs and the WordPress version it was tested up to.
    """
    try:
        reg, ptype, s = resolve_package(slug, package_type, registry)
        async with new_client() as client:
            pkg = await fetch_package(client, reg, ptype, s)
    except Exception as e:
        raise ToolError(_error_text(e))

    info = summarize(pkg)
    if not info["latest"]:
        raise ToolError(f"{package_name(reg, ptype, s)} has no stable releases.")
    return _dump({
        "package": package_name(reg, ptype, s),
        "registry": reg,
        "latest_version": info["latest"],
        "latest_released": info["latest_released"] or "unknown",
        "latest_prerelease": info["latest_prerelease"],
        "requirements": info["requirements"],
        "download_url": pkg["versions"][info["latest"]]["download_url"],
        "recent_versions": info["stable"][:limit],
        "total_stable_versions": len(info["stable"]),
        "registry_url": registry_url(reg, ptype, s),
        **_extras(info),
    })


@mcp.tool(
    name="wpackagist_get_all_versions",
    title="All versions of a WordPress plugin or theme",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_get_all_versions(
    slug: SlugArg,
    package_type: TypeArg = None,
    registry: RegistryArg = None,
    limit: Annotated[int, Field(ge=1, le=500, description="Max versions to return (1-500)")] = 50,
    include_prereleases: Annotated[
        bool, Field(description="Include alpha/beta/RC versions (flagged with prerelease=true)")
    ] = False,
) -> str:
    """
    Get the version history of a WordPress plugin or theme, newest first, with download
    URLs. Useful for pinning a specific version in composer.json.
    """
    try:
        reg, ptype, s = resolve_package(slug, package_type, registry)
        async with new_client() as client:
            pkg = await fetch_package(client, reg, ptype, s)
    except Exception as e:
        raise ToolError(_error_text(e))

    info = summarize(pkg)
    pool = info["ordered"] if include_prereleases else info["stable"]
    return _dump({
        "package": package_name(reg, ptype, s),
        "registry": reg,
        "versions": [
            {
                "version": v,
                "prerelease": is_prerelease(v),
                "download_url": pkg["versions"][v]["download_url"],
            }
            for v in pool[:limit]
        ],
        "shown": min(limit, len(pool)),
        "total": len(pool),
        **_extras(info),
    })


def _bulk_items(packages: List[str], registry: Optional[str]) -> Tuple[List[Tuple[str, str, str]], Dict[str, str], List[str]]:
    """Resolve + de-duplicate bulk entries. Returns (items, errors_by_input, duplicates)."""
    items: List[Tuple[str, str, str]] = []
    errors: Dict[str, str] = {}
    seen: set = set()
    duplicates: List[str] = []
    for raw in packages:
        try:
            item = resolve_package(raw, None, registry)
        except PackageError as e:
            errors[raw] = str(e)
            continue
        if item in seen:
            duplicates.append(raw)
            continue
        seen.add(item)
        items.append(item)
    return items, errors, duplicates


@mcp.tool(
    name="wpackagist_bulk_latest_versions",
    title="Latest versions for several plugins/themes",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_bulk_latest_versions(
    packages: Annotated[
        List[str],
        Field(
            min_length=1,
            max_length=MAX_BULK,
            description=(
                "Up to 20 packages: 'akismet' (plugin), 'theme:astra', 'wp-plugin/akismet', "
                "'wpackagist-theme/twentytwentyfour'."
            ),
        ),
    ],
    registry: RegistryArg = None,
) -> str:
    """Get the latest stable version of several WordPress plugins/themes in one call."""
    items, errors, duplicates = _bulk_items(packages, registry)
    fetched = await fetch_many(items)

    results: Dict[str, Any] = {k: {"error": v} for k, v in errors.items()}
    for (reg, ptype, s), pkg in zip(items, fetched):
        name = package_name(reg, ptype, s)
        if isinstance(pkg, BaseException):
            results[name] = {"error": _error_text(pkg)}  # type: ignore[arg-type]
            continue
        info = summarize(pkg)
        if not info["latest"]:
            results[name] = {"error": "No stable releases."}
            continue
        results[name] = {
            "latest_version": info["latest"],
            "latest_released": info["latest_released"] or "unknown",
            "latest_prerelease": info["latest_prerelease"],
            "requirements": info["requirements"],
            **_extras(info),
        }
    out: Dict[str, Any] = {"results": results, "queried": len(items)}
    if duplicates:
        out["duplicates_ignored"] = duplicates
    return _dump(out)


@mcp.tool(
    name="wpackagist_search",
    title="Search WordPress plugins and themes",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_search(
    query: Annotated[str, Field(min_length=1, max_length=100, description="Search term")],
    package_type: Annotated[
        Literal["plugin", "theme", "any"], Field(description="Filter by type")
    ] = "any",
    per_page: Annotated[int, Field(ge=1, le=20, description="Results per type (1-20)")] = 10,
    registry: Annotated[
        Registry,
        Field(description="Registry whose Composer names are returned in composer_require"),
    ] = "wpackagist",
) -> str:
    """
    Search WordPress.org plugins/themes by keyword (both registries mirror WordPress.org).
    Returns slug, name, latest version, installs and the Composer name to require.
    """
    q = quote(query, safe="")
    targets = []
    if package_type in ("any", "plugin"):
        targets.append((
            "plugin",
            f"{WORDPRESS_API_BASE}/plugins/info/1.2/?action=query_plugins&request[search]={q}"
            f"&request[per_page]={per_page}&request[fields][versions]=0",
        ))
    if package_type in ("any", "theme"):
        targets.append((
            "theme",
            f"{WORDPRESS_API_BASE}/themes/info/1.2/?action=query_themes&request[search]={q}"
            f"&request[per_page]={per_page}",
        ))

    async with new_client() as client:
        responses = await asyncio.gather(*[get_with_retry(client, u) for _, u in targets], return_exceptions=True)

    found: List[Dict[str, Any]] = []
    errors: List[str] = []
    for (kind, _), resp in zip(targets, responses):
        try:
            if isinstance(resp, BaseException):
                raise resp
            resp.raise_for_status()
            data = _json(resp)
        except Exception as e:
            errors.append(f"{kind} search failed: {_error_text(e)}")
            continue
        for p in data.get(f"{kind}s", []) or []:
            slug = p.get("slug", "")
            found.append({
                "type": kind,
                "slug": slug,
                "name": html.unescape(p.get("name") or ""),
                "version": p.get("version", "unknown"),
                "description": html.unescape(p.get("short_description") or p.get("description") or "")[:150],
                "composer_require": package_name(registry, kind, slug),
                "active_installs": p.get("active_installs", 0),
                "last_updated": p.get("last_updated", ""),
            })

    if errors and not found:
        raise ToolError("; ".join(errors))
    out: Dict[str, Any] = {"query": query, "registry": registry, "count": len(found), "results": found}
    if errors:
        out["errors"] = errors
    return _dump(out)


def _split_version(raw: str) -> Tuple[str, Optional[str]]:
    """'theme:astra:4.1.0' -> ('theme:astra', '4.1.0'); the version is None when absent."""
    entry, installed = raw.strip(), None
    type_prefix = ""
    for t in ("plugin:", "theme:"):
        if entry.lower().startswith(t):
            type_prefix, entry = t, entry[len(t):]
    head, sep, tail = entry.rpartition(":")
    if sep and head and re.match(r"^v?\d", tail.strip(), re.IGNORECASE):
        entry, installed = head, tail.strip()
    return type_prefix + entry, installed


@mcp.tool(
    name="wpackagist_check_updates",
    title="Check installed plugins/themes for updates",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_check_updates(
    packages: Annotated[
        List[str],
        Field(
            min_length=1,
            max_length=MAX_BULK,
            description=(
                "Up to 20 'package:installed_version' items, e.g. 'woocommerce:8.4.0', "
                "'theme:astra:4.1.0', 'wp-plugin/akismet:5.3'. A bare name shows latest only."
            ),
        ),
    ],
    registry: RegistryArg = None,
    php_version: PhpArg = None,
    wp_version: WpArg = None,
) -> str:
    """
    Compare installed versions of WordPress plugins/themes with the latest stable release.
    Pass php_version and wp_version to also check whether that release supports them.
    """
    env = _environment({}, {}, php_version, wp_version)
    parsed: List[Tuple[str, Tuple[str, str, str], Optional[str]]] = []
    results: Dict[str, Any] = {}
    for raw in packages:
        entry, installed = _split_version(raw)
        try:
            parsed.append((raw, resolve_package(entry, None, registry), installed))
        except PackageError as e:
            results[raw] = {"error": str(e)}

    unique = list(dict.fromkeys(item for _, item, _ in parsed))
    fetched = dict(zip(unique, await fetch_many(unique)))

    for raw, item, installed in parsed:
        name = package_name(*item)
        key = name if sum(1 for _, i, _ in parsed if i == item) == 1 else f"{name}:{installed or ''}"
        pkg = fetched[item]
        if isinstance(pkg, BaseException):
            results[key] = {"error": _error_text(pkg)}  # type: ignore[arg-type]
            continue
        info = summarize(pkg)
        latest = info["latest"]
        if not latest:
            results[key] = {"error": "No stable releases."}
            continue
        row: Dict[str, Any] = {
            "latest_version": latest,
            "latest_released": info["latest_released"] or "unknown",
            "requirements": info["requirements"],
        }
        if installed:
            upd = version_gt(latest, installed)
            row.update({
                "installed_version": installed,
                "update_available": upd,
                "status": "update available" if upd
                else _behind_status(info) if info["behind"] else "up to date",
            })
        else:
            row["note"] = "No installed version given; showing latest only."
        if php_version or wp_version:
            _with_compatibility(row, info, env)
        results[key] = {**row, **_extras(info)}

    return _dump({
        "summary": {
            "up_to_date": sum(1 for r in results.values() if r.get("status") == "up to date"),
            "updates_available": sum(1 for r in results.values() if r.get("update_available") is True),
            "registry_behind": sum(1 for r in results.values() if "wordpress_org_version" in r),
            **(_compat_counts(list(results.values())) if php_version or wp_version else {}),
            "errors": sum(1 for r in results.values() if "error" in r),
        },
        "packages": results,
    })


def _entries_from_json(data: Dict[str, Any], include_dev: bool) -> List[Dict[str, Any]]:
    """WordPress dependencies declared in a decoded composer.json."""
    entries: List[Dict[str, Any]] = []
    for source in ("require", "require-dev") if include_dev else ("require",):
        deps = data.get(source)
        for pkg, constraint in (deps.items() if isinstance(deps, dict) else ()):
            reg, ptype, slug = parse_package_name(str(pkg))
            if reg is None or ptype is None:
                continue
            entries.append({
                "item": (reg, ptype, slug),
                "package": package_name(reg, ptype, slug),
                "constraint": constraint if isinstance(constraint, str) else None,
                "source": source,
            })
    return entries


def _is_dev_version(v: str) -> bool:
    v = v.strip().lower()
    return v.startswith("dev-") or v.endswith("-dev")


def _constraint_status(c: Optional[str], info: Dict[str, Any], newest: Optional[str]) -> Dict[str, Any]:
    """Compare with the constraint only (no composer.lock): its lower bound stands in for the installed version."""
    latest = info["latest"]
    understood = bool(c) and parse_constraint(c) is not None  # type: ignore[arg-type]
    lower = constraint_lower_bound(c) if understood else None  # type: ignore[arg-type]
    allows = satisfies(latest, c) if understood else None  # type: ignore[arg-type]
    upd = version_gt(latest, lower) if lower else None
    if c is None:
        status = "constraint is not a string; showing latest"
    elif c.strip().lower().startswith("dev-") or "#" in c:
        status = "tracks a dev branch/commit; compare manually"
    elif not understood:
        status = "constraint not understood; compare manually"
    elif allows is False and lower and version_gt(lower, latest):
        status = "constraint asks for a version newer than the latest release"
    elif allows is False:
        status = "latest is OUTSIDE the constraint: widen it to upgrade"
        if newest and lower and version_gt(newest, lower):
            status += f" (newest it allows: {newest})"
    elif upd:
        status = "newer version allowed by constraint: run composer update"
    elif info["behind"]:
        status = _behind_status(info)
    elif lower:
        status = "up to date"
    else:
        status = "unpinned: showing latest"
    return {
        "constraint_lower_bound": lower,
        "constraint_allows_latest": allows,
        "update_available": upd,
        "status": status,
    }


def _locked_status(
    c: Optional[str], installed: Optional[str], info: Dict[str, Any], newest: Optional[str]
) -> Dict[str, Any]:
    """Compare the exact version in composer.lock with the latest release and the constraint."""
    latest = info["latest"]
    allows = satisfies(latest, c) if c else None
    upd: Optional[bool] = None
    if installed is None:
        status = "in composer.json but not in composer.lock: run composer update"
    elif _is_dev_version(installed):
        status = "tracks a dev branch/commit; compare manually"
    elif parse_version(installed) is None:
        status = "installed version not understood; compare manually"
    else:
        upd = version_gt(latest, installed)
        if version_gt(installed, latest):
            status = "installed version is newer than the latest release"
        elif not upd:
            status = _behind_status(info) if info["behind"] else "up to date"
        elif c is None:
            status = "update available"
        elif allows is None:
            status = "update available, but the constraint was not understood"
        elif allows:
            status = "update available: run composer update"
        elif newest and version_gt(newest, installed):
            status = f"composer update gives {newest}; widen the constraint to get {latest}"
        else:
            status = f"newest its constraint allows; widen it to get {latest}"
    return {"constraint_allows_latest": allows, "update_available": upd, "status": status}


def _core_package(data: Dict[str, Any], lock: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The project's WordPress core package as {package, constraint, installed}, or None."""
    deps: Dict[str, Any] = {}
    for section in ("require-dev", "require"):
        if isinstance(data.get(section), dict):
            deps.update(data[section])
    locked: Dict[str, str] = {}
    for section in ("packages-dev", "packages"):
        for p in lock.get(section) if isinstance(lock.get(section), list) else ():
            if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("version"), str):
                locked[p["name"].lower()] = p["version"]
    for name in [n for n in CORE_PACKAGES if n in deps] + [n for n in CORE_PACKAGES if n in locked]:
        constraint = deps.get(name)
        return {
            "package": name,
            "constraint": constraint if isinstance(constraint, str) else None,
            "installed": locked.get(name),
        }
    return None


async def _audit_core(core: Dict[str, Any], env: Dict[str, Any], locked: bool) -> Dict[str, Any]:
    """Compare the project's WordPress core with the latest release and its own branch."""
    c, installed = core["constraint"], core["installed"]
    base: Dict[str, Any] = {"package": core["package"], "constraint": c}
    if locked:
        base["installed_version"] = installed
    try:
        async with new_client() as client:
            info = summarize(await fetch_core(client, core["package"]))
    except Exception as e:
        return {**base, "error": _error_text(e)}
    if not info["latest"]:
        return {**base, "error": "No stable releases."}
    newest = next((v for v in info["stable"] if satisfies(v, c)), None) if c else None
    result = _locked_status(c, installed, info, newest) if locked else _constraint_status(c, info, newest)
    # Older branches keep getting security fixes, so point at the newest patch of the current one.
    current = parse_version((installed if locked else result["constraint_lower_bound"]) or "")
    branch = next((v for v in info["stable"] if current and parse_version(v)[0][:2] == current[0][:2]), None)  # type: ignore[index]
    row = _with_compatibility({
        **base,
        "latest_version": info["latest"],
        "newest_in_constraint": newest,
        "newest_in_branch": branch,
        **result,
    }, info, env, core=True)
    if branch and current and parse_version(branch) > current and branch != info["latest"]:  # type: ignore[operator]
        row["status"] += f". {branch} is the newest patch of your current branch"
    return row


async def _audit(
    entries: List[Dict[str, Any]],
    project: Any,
    env: Dict[str, Any],
    core: Optional[Dict[str, Any]] = None,
    locked: bool = False,
    security: bool = False,
) -> Dict[str, Any]:
    """Look up every entry and compare. With locked=True, entries carry an 'installed' version."""
    if len(entries) > MAX_COMPOSER_DEPS:
        raise ToolError(f"Too many WordPress dependencies ({len(entries)}); the limit is {MAX_COMPOSER_DEPS}.")
    names = [e["package"] for e in entries]
    valid = []
    report: Dict[str, Any] = {}
    for e in entries:
        e["key"] = e["package"] if names.count(e["package"]) == 1 else f'{e["package"]} ({e["source"]})'
        if not _SLUG_RE.match(e["item"][2]):
            report[e["key"]] = {"source": e["source"], "error": "Invalid package slug."}
        else:
            valid.append(e)
    unique = list(dict.fromkeys(e["item"] for e in valid))
    paths = [f"{ptype}/{slug}" for _, ptype, slug in unique] if security else []
    core_version = core["installed"] if security and core else None
    if core_version and parse_version(core_version) and not _is_dev_version(core_version):
        paths.append(f"core/{core_version}")
    fetched, core_row, vuln_data = await asyncio.gather(
        fetch_many(unique),
        _audit_core(core, env, locked) if core else asyncio.sleep(0),
        _vulnerability_data(paths),
    )
    by_item = dict(zip(unique, fetched))

    for e in valid:
        pkg, c, installed = by_item[e["item"]], e["constraint"], e.get("installed")
        base: Dict[str, Any] = {"constraint": c, "source": e["source"]}
        if locked:
            base["installed_version"] = installed
        if isinstance(pkg, BaseException):
            report[e["key"]] = {**base, "error": _error_text(pkg)}  # type: ignore[arg-type]
            continue
        info = summarize(pkg)
        if not info["latest"]:
            report[e["key"]] = {**base, "error": "No stable releases."}
            continue
        newest = next((v for v in info["stable"] if satisfies(v, c)), None) if c else None
        if locked:
            result = _locked_status(c, installed, info, newest)
            if c and installed and not _is_dev_version(installed) and satisfies(installed, c) is False:
                info["warnings"].append(
                    f"composer.lock has {installed}, which does not match the constraint {c} in "
                    "composer.json. The lock file is out of date: run composer update for this package."
                )
        else:
            result = _constraint_status(c, info, newest)
        report[e["key"]] = _with_compatibility({
            **base,
            "latest_version": info["latest"],
            "newest_in_constraint": newest,
            "latest_released": info["latest_released"] or "unknown",
            **result,
            **_extras(info),
        }, info, env)

    if security:
        for e in valid:  # closed or missing packages too: those need the check most
            _add_vulnerabilities(
                report[e["key"]], vuln_data[f"{e['item'][1]}/{e['item'][2]}"], e.get("installed")
            )
        if core_row:
            _add_vulnerabilities(core_row, vuln_data.get(f"core/{core_version}"), core_version, core=True)
            await _add_core_fix(core_row)

    regs = [e["item"][0] for e in entries]
    rows = list(report.values())
    summary: Dict[str, Any] = {
        "project": project,
        "total_wordpress_deps": len(entries),
        "by_registry": {r: regs.count(r) for r in ("wpackagist", "wp-packages") if r in regs},
        "updates_available": sum(1 for r in rows if r.get("update_available") is True),
        "outside_constraint": sum(1 for r in rows if r.get("constraint_allows_latest") is False),
        "registry_behind": sum(1 for r in rows if "wordpress_org_version" in r),
        "up_to_date": sum(1 for r in rows if r.get("status") == "up to date"),
        **_compat_counts(rows),
        "errors": sum(1 for r in rows if "error" in r),
    }
    if security:
        summary.update(_security_counts(rows + ([core_row] if core_row else [])))
    if locked:
        summary["not_in_lock"] = sum(1 for e in entries if e.get("installed") is None)
    out: Dict[str, Any] = {"summary": summary, "environment": env}
    if core_row:
        out["wordpress_core"] = core_row
    out["packages"] = report
    if security:
        out["security_source"] = VULN_SOURCE
    return out


_NO_DEPS_NOTE = (
    "No WordPress registry dependencies found. Names must start with "
    "wpackagist-plugin/, wpackagist-theme/, wp-plugin/ or wp-theme/."
)


@mcp.tool(
    name="wpackagist_parse_composer_json",
    title="Audit a composer.json's WordPress dependencies",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_parse_composer_json(
    composer_json: Annotated[
        str,
        Field(
            min_length=2,
            max_length=MAX_COMPOSER_JSON_CHARS,
            description="Full contents of composer.json",
        ),
    ],
    include_dev: Annotated[bool, Field(description="Also check require-dev")] = False,
    php_version: PhpArg = None,
    wp_version: WpArg = None,
) -> str:
    """
    Audit the WordPress dependencies in pasted composer.json text (both registries in one
    pass). For each it reports the constraint, its lower bound, the latest stable version, the
    newest version the constraint allows, and whether the latest is newer than the lower bound.
    It also covers WordPress core and checks each release against the project's PHP and
    WordPress versions (taken from the file, or from php_version / wp_version).
    The installed versions are unknown here: for a project on this machine use
    wpackagist_audit_project, which reads composer.lock.
    """
    try:
        data = json.loads(composer_json)
    except json.JSONDecodeError as e:
        raise ToolError(f"Invalid JSON: {e}")
    if not isinstance(data, dict):
        raise ToolError("composer.json must be a JSON object.")
    project = data.get("name", "unknown")
    entries = _entries_from_json(data, include_dev)
    env, core = _environment(data, {}, php_version, wp_version), _core_package(data, {})
    if not entries and not core:
        return _dump({
            "summary": {"project": project, "total_wordpress_deps": 0},
            "packages": {},
            "note": _NO_DEPS_NOTE + ("" if include_dev else " Pass include_dev=true to scan require-dev."),
        })
    return _dump(await _audit(entries, project, env, core))


def _read_composer_file(path: Path) -> Optional[Dict[str, Any]]:
    """Decode a composer.json/composer.lock, or None if it doesn't exist. Errors never quote its contents."""
    try:
        if not path.is_file():
            return None
        if path.stat().st_size > MAX_COMPOSER_FILE_BYTES:
            raise ToolError(f"{path} is too large.")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as e:
        raise ToolError(f"Cannot read {path}: {e.strerror or type(e).__name__}")
    except (ValueError, RecursionError):
        raise ToolError(f"{path} is not valid JSON.")
    if not isinstance(data, dict):
        raise ToolError(f"{path} must contain a JSON object.")
    return data


def _locked_packages(lock: Dict[str, Any], section: str) -> Dict[str, Tuple[Tuple[str, str, str], str]]:
    """WordPress packages in one composer.lock section: {package: (item, version)}."""
    found: Dict[str, Tuple[Tuple[str, str, str], str]] = {}
    packages = lock.get(section)
    for p in packages if isinstance(packages, list) else ():
        name, version = (p.get("name"), p.get("version")) if isinstance(p, dict) else (None, None)
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        reg, ptype, slug = parse_package_name(name)
        if reg and ptype:
            found[package_name(reg, ptype, slug)] = ((reg, ptype, slug), version)
    return found


@mcp.tool(
    name="wpackagist_audit_project",
    title="Audit a Composer project's installed WordPress plugins and themes",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_audit_project(
    path: Annotated[
        str,
        Field(
            min_length=1,
            max_length=4096,
            description=(
                "Absolute path of the project folder that holds composer.json / composer.lock "
                "(or of either file). For Bedrock this is the Bedrock root."
            ),
        ),
    ],
    include_dev: Annotated[bool, Field(description="Also check dev packages")] = False,
    php_version: PhpArg = None,
    wp_version: WpArg = None,
    check_vulnerabilities: Annotated[
        bool,
        Field(
            description=(
                "Look up known vulnerabilities of the installed versions. Sends the plugin/theme "
                "slugs and the WordPress version to wpvulnerability.net"
            )
        ),
    ] = True,
) -> str:
    """
    Audit the WordPress plugins and themes of a Composer project on this machine. Reads
    composer.lock for the exact installed versions and composer.json for the constraints, so
    there is no need to paste either file. For each package it reports the installed version,
    the latest stable version, the newest version the constraint allows (what 'composer update'
    would install) and what to do. Without a composer.lock it falls back to the constraints.
    It also covers WordPress core, and checks whether each plugin's latest release supports the
    project's PHP and WordPress versions. Those are read from the project; composer.json often
    only gives a minimum PHP, so pass php_version if you know what the server runs.
    Installed versions are checked for known vulnerabilities; report those first. A security
    status of 'unknown' or 'unconfirmed' must never be presented as safe.
    Only those two files are read, and nothing is changed.
    """
    network = "Network and device paths are not supported. Pass a local project folder."
    # Checked before any filesystem call: on Windows, merely opening \\\\host\\share sends the
    # user's NTLM credentials to that host.
    if re.match(r"[\\/]{2}", path.strip()):
        raise ToolError(network)
    try:
        root = Path(path.strip()).expanduser()
    except RuntimeError:
        raise ToolError("Could not resolve '~' in the path. Pass an absolute path.")
    if re.match(r"[\\/]{2}", str(root)):  # e.g. a home folder on a network share
        raise ToolError(network)
    if not root.is_absolute():
        raise ToolError("Pass an absolute path to the project folder.")
    if root.name in ("composer.json", "composer.lock"):
        root = root.parent
    data = _read_composer_file(root / "composer.json")
    lock = _read_composer_file(root / "composer.lock")
    if data is None and lock is None:
        raise ToolError(f"No composer.json or composer.lock found in {root}.")

    project = (data or {}).get("name", "unknown")
    main_locked = _locked_packages(lock or {}, "packages")
    dev_locked = _locked_packages(lock or {}, "packages-dev")
    locked = {**dev_locked, **main_locked}

    entries = _entries_from_json(data or {}, include_dev)
    declared = {e["package"] for e in _entries_from_json(data or {}, True)}
    for e in entries:
        e["installed"] = locked[e["package"]][1] if e["package"] in locked else None
    for name, (item, version) in (locked if include_dev else main_locked).items():
        if name not in declared:
            entries.append({
                "item": item,
                "package": name,
                "constraint": None,
                "source": "composer.lock" if data is None else "transitive",
                "installed": version,
            })
    included = {e["package"] for e in entries}
    skipped = len((declared | set(dev_locked)) - included)

    env = _environment(data or {}, lock or {}, php_version, wp_version)
    core = _core_package(data or {}, lock or {})
    if entries or core:
        out = await _audit(
            entries, project, env, core, locked=lock is not None,
            security=check_vulnerabilities and lock is not None,
        )
    else:
        out = {
            "summary": {"project": project, "total_wordpress_deps": 0},
            "packages": {},
            "note": _NO_DEPS_NOTE,
        }
    if skipped:
        out["summary"]["dev_packages_skipped"] = skipped
    if lock is None and entries:
        out["note"] = (
            "No composer.lock found, so the installed versions are unknown: each constraint's "
            "lower bound is used instead, and vulnerabilities were not checked."
        )
    return _dump(out)


@mcp.tool(
    name="wpackagist_check_vulnerabilities",
    title="Check plugin, theme and WordPress versions for known vulnerabilities",
    annotations=_READ_ONLY,
    structured_output=False,
)
async def wpackagist_check_vulnerabilities(
    packages: Annotated[
        List[str],
        Field(
            max_length=MAX_BULK,
            description=(
                "Up to 20 'package:installed_version' items, e.g. 'woocommerce:8.4.0', "
                "'theme:astra:4.1.0', 'wp-plugin/akismet:5.3'. The version is required."
            ),
        ),
    ] = [],
    wp_version: Annotated[
        Optional[str], Field(max_length=32, description="Installed WordPress version to check, e.g. '6.7.1'")
    ] = None,
) -> str:
    """
    Check installed versions of plugins, themes and WordPress itself for known vulnerabilities.
    For a Composer project use wpackagist_audit_project instead: it reads the versions itself.
    Sends the slugs and the WordPress version to wpvulnerability.net. A status of 'unknown' or
    'unconfirmed' must never be presented as safe.
    """
    if not packages and not wp_version:
        raise ToolError("Give at least one 'package:version', or wp_version.")
    if wp_version is not None and (parse_version(wp_version) is None or _is_dev_version(wp_version)):
        raise ToolError(f"wp_version must be a version number such as 6.7.1, not {wp_version!r}.")

    checks: List[Tuple[str, str, str]] = []  # (result key, path, version)
    results: Dict[str, Any] = {}
    for raw in packages:
        name, installed = _split_version(raw)
        try:
            _, ptype, slug = resolve_package(name, None, None)
        except PackageError as e:
            results[raw] = {"error": str(e)}
            continue
        if installed is None:
            results[raw] = {"error": "Add the installed version, e.g. 'woocommerce:8.4.0'."}
            continue
        checks.append((f"{ptype}/{slug}:{installed}", f"{ptype}/{slug}", installed))
    core = wp_version.strip() if wp_version else None
    data = await _vulnerability_data([p for _, p, _ in checks] + ([f"core/{core}"] if core else []))

    for key, path, installed in checks:
        row: Dict[str, Any] = {}
        _add_vulnerabilities(row, data[path], installed)
        results[key] = row
    out: Dict[str, Any] = {}
    if core:
        core_row: Dict[str, Any] = {}
        _add_vulnerabilities(core_row, data[f"core/{core}"], core, core=True)
        out["wordpress_core"] = {"version": core, **core_row}
    rows = list(results.values()) + ([out["wordpress_core"]] if core else [])
    return _dump({
        "summary": {**_security_counts(rows), "errors": sum(1 for r in rows if "error" in r)},
        **out,
        "packages": results,
        "security_source": VULN_SOURCE,
    })


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
