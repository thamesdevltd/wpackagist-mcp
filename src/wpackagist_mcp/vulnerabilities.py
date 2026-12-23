"""
Match installed versions against WPVulnerability records (https://www.wpvulnerability.com,
data released under CC0 1.0).

The guiding rule: anything that can't be checked is "unknown" or "unconfirmed", never "none_known".
"""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Optional

from .versions import parse_version

VULNERABLE = "vulnerable"
UNCONFIRMED = "unconfirmed"
NONE_KNOWN = "none_known"
UNKNOWN = "unknown"

MAX_LISTED = 5
_SEVERITIES = {"c": "critical", "h": "high", "m": "medium", "l": "low", "n": "none"}
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}\Z")


# Versions parse_version() reads without dropping anything. It ignores a fifth number, '-1' or a
# lone letter ('5.3.1a'), which is fine for sorting but not for deciding that a version is fixed.
_EXACT_RE = re.compile(
    r"v?\d{1,9}(\.\d{1,9}){0,3}([.\-_+]?((alpha|beta|rc|patch|pl)[.\-_]?\d{0,9}|[abcp]\d{1,9}))?", re.IGNORECASE
)


def canonical_core(version: str) -> str:
    """WordPress calls it '6.7', some Composer packages '6.7.0'."""
    v = version.strip().lower().lstrip("v")
    return v[:-2] if re.fullmatch(r"\d+\.\d+\.0", v) else v


def _compare(version: str, op: str, bound: str) -> Optional[bool]:
    v, b = parse_version(version), parse_version(bound)
    if v is None or b is None:
        return None
    if v[0] == b[0] and not all(_EXACT_RE.fullmatch(s.strip()) for s in (version, bound)):
        return None  # the part that would decide it was dropped by the parser
    return {"lt": v < b, "le": v <= b, "gt": v > b, "ge": v >= b, "eq": v == b, "ne": v != b}.get(op)


def affects(version: str, operator: Any) -> Optional[bool]:
    """
    Is version inside a record's affected range? None means it can't be ruled out: the range is
    unreadable, or the record is marked unfixed but was written for an older version.
    """
    if not isinstance(operator, dict):
        return None
    results: List[Optional[bool]] = []
    for side in ("min", "max"):
        op, bound = operator.get(f"{side}_operator"), operator.get(f"{side}_version")
        if op is None and bound is None:
            continue
        results.append(_compare(version, op, bound) if isinstance(op, str) and isinstance(bound, str) else None)
    if False in results:
        past_max = results[-1] is False and _compare(version, "ge", str(operator.get("max_version")))
        if past_max and str(operator.get("unfixed")) == "1":
            return None
        return False
    return None if None in results else True


def _text(value: Any, limit: int = 160) -> str:
    """One clean line of third-party text."""
    text = " ".join(html.unescape(str(value or "")).split())
    text = "".join(ch for ch in text if ch.isprintable())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _describe(record: Dict[str, Any]) -> Dict[str, Any]:
    raw = record.get("source")
    sources = [s for s in raw if isinstance(s, dict)] if isinstance(raw, list) else []
    cve = next((s["id"] for s in sources if isinstance(s.get("id"), str) and _CVE_RE.match(s["id"])), None)
    titled = next((s for s in sources if s.get("name") and s.get("name") != s.get("id")), None)
    described = next((s["description"] for s in sources if s.get("description")), None)
    title = titled["name"] if titled else re.sub(r"^\[\w+\]\s*", "", str(described or record.get("name") or ""))
    link = next((s["link"] for s in sources if str(s.get("link") or "").startswith("https://")), None)

    raw_impact = record.get("impact")
    impact: Dict[str, Any] = raw_impact if isinstance(raw_impact, dict) else {}
    severity, score = "unrated", None
    for key in ("cvss3", "cvss4", "cvss"):
        cvss = impact.get(key)
        label = str(cvss.get("severity") or "").lower() if isinstance(cvss, dict) else ""
        label = _SEVERITIES.get(label, label)
        if label in _RANK:
            severity = label
            try:
                score = float(cvss.get("score"))  # type: ignore[union-attr]
            except (TypeError, ValueError):
                score = None
            break
    ssvc = impact.get("ssvc")
    op = record.get("operator")
    op = op if isinstance(op, dict) else {}
    out: Dict[str, Any] = {
        "title": _text(title),
        "cve": cve,
        "severity": severity,
        "cvss": score,
    }
    if op.get("max_operator") == "lt" and op.get("max_version"):
        out["fixed_in"] = _text(op["max_version"], 32)
    elif op.get("max_operator") in ("le", "eq") and op.get("max_version"):
        out["affected_up_to"] = _text(op["max_version"], 32)
    if str(op.get("unfixed")) == "1":
        out["marked_unfixed"] = True
    if isinstance(ssvc, dict) and (ssvc.get("kev") is True or ssvc.get("exploitation") == "active"):
        out["exploited_in_the_wild"] = True
    out["link"] = _text(link, 300) if link else None
    return out


def _sort_key(d: Dict[str, Any]):
    return (d.get("exploited_in_the_wild", False), _RANK.get(d["severity"], 1.5), d["cvss"] or 0)


def _listing(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Describe records, most urgent first, dropping repeats of the same issue."""
    seen, out = set(), []
    for d in sorted((_describe(r) for r in records), key=_sort_key, reverse=True):
        key = d["cve"] or d["title"].lower()
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out


def unknown(reason: str) -> Dict[str, Any]:
    return {"status": UNKNOWN, "reason": reason}


def _found(affected: List[Dict[str, Any]], unsure: List[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"status": VULNERABLE if affected else UNCONFIRMED}
    listed = _listing(affected or unsure)
    out["count"] = len(listed)
    out["highest_severity"] = max((d["severity"] for d in listed), key=lambda s: _RANK.get(s, 1.5))
    if any(d.get("exploited_in_the_wild") for d in listed):
        out["exploited_in_the_wild"] = True
    if affected and unsure:
        shown = {d["cve"] or d["title"].lower() for d in listed}
        maybe = [d for d in _listing(unsure) if (d["cve"] or d["title"].lower()) not in shown]
        if maybe:
            out["unconfirmed_count"] = len(maybe)
            out["unconfirmed"] = maybe[:MAX_LISTED]
    if not affected:
        out["reason"] = (
            "Listed as unfixed, or with an unreadable version range, so it isn't clear whether "
            "the installed version is affected. Check the links."
        )
    out["vulnerabilities"] = listed[:MAX_LISTED]
    if len(listed) > MAX_LISTED:
        out["not_shown"] = len(listed) - MAX_LISTED
    return out


def assess(
    data: Any, installed: str, newest_in_constraint: Optional[str] = None, latest: Optional[str] = None
) -> Dict[str, Any]:
    """Assess one plugin/theme version against a WPVulnerability 'data' object."""
    if parse_version(installed) is None:
        return unknown("The installed version isn't a release number, so it can't be compared.")
    if not isinstance(data, dict):
        return unknown("The vulnerability database returned an unexpected answer.")
    records = data.get("vulnerability")
    if records is None:
        if not data.get("name"):
            return unknown("Not in the vulnerability database.")
        return {"status": NONE_KNOWN}
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        return unknown("The vulnerability database returned an unexpected answer.")

    verdicts = [(r, affects(installed, r.get("operator"))) for r in records]
    affected = [r for r, v in verdicts if v]
    unsure = [r for r, v in verdicts if v is None]
    if not affected and not unsure:
        return {"status": NONE_KNOWN}
    out = _found(affected, unsure)
    if affected:
        def clean(v: Optional[str]) -> bool:
            return v is not None and all(affects(v, r.get("operator")) is False for r in records)

        if clean(newest_in_constraint):
            out["fix"] = f"composer update gives {newest_in_constraint}, which has none of these"
        elif clean(latest):
            out["fix"] = f"update to {latest}, which has none of these" + (
                " (widen the constraint first)" if newest_in_constraint else ""
            )
        elif latest:
            out["fix"] = "no release is confirmed free of these: consider removing or replacing it"
    return out


def assess_core(data: Any, installed: str) -> Dict[str, Any]:
    """
    Assess a WordPress version. Core data is per version, so every record listed applies. When
    nothing is listed, 'release_status' (from wordpress.org) must confirm the version exists.
    """
    if not isinstance(data, dict) or data.get("core") != canonical_core(installed):
        return unknown("The vulnerability database returned an unexpected answer.")
    records = data.get("vulnerability")
    if records is None:
        release = data.get("release_status")
        if release == "insecure":
            return {"status": UNCONFIRMED, "reason": "Nothing is listed, but wordpress.org marks this version as insecure."}
        if release not in ("latest", "outdated"):
            return unknown("Nothing is listed, and wordpress.org could not confirm this is a released version.")
        return {
            "status": NONE_KNOWN,
            "note": "Nothing is listed for this version. For a brand-new release that may mean it hasn't been reviewed yet.",
        }
    if not isinstance(records, list) or not records or not all(isinstance(r, dict) for r in records):
        return unknown("The vulnerability database returned an unexpected answer.")
    return _found(records, [])
