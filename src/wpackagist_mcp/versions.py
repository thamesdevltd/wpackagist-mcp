"""
Composer-style version parsing, comparison and constraint matching for WordPress tags.

WordPress.org tags are loosely formatted ("1.6", "1.6.0", "16.6-a.1", "3.1.0-beta1",
"11.4.0-rc.2", "V2.0"). Versions are normalised the way Composer does it: a 4-part
numeric core padded with zeros, plus a stability rank (dev < alpha < beta < RC < stable)
and a stability number.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

VersionKey = Tuple[Tuple[int, int, int, int], int, int]

_STABILITY = {
    "dev": 0,
    "alpha": 1, "a": 1,
    "beta": 2, "b": 2,
    "rc": 3, "c": 3,
    "stable": 4,
    "patch": 5, "pl": 5, "p": 5,
}
STABLE_RANK = 4
MAX_CONSTRAINT_LEN = 256

_CORE_RE = re.compile(r"^v?(\d{1,9}(?:\.\d{1,9}){0,3})(?!\d)(.*)$", re.IGNORECASE)
_SUFFIX_RE = re.compile(r"^[.\-_+]?([a-z]+)[.\-_]?(\d{0,9})", re.IGNORECASE)


def parse_version(v: str) -> Optional[VersionKey]:
    """Return a sortable key, or None if the string is not a version (e.g. 'trunk')."""
    m = _CORE_RE.match(v.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    core = tuple((nums + [0, 0, 0, 0])[:4])
    rest = m.group(2).strip()
    if not rest:
        return (core, STABLE_RANK, 0)  # type: ignore[return-value]
    s = _SUFFIX_RE.match(rest)
    if not s:
        return (core, STABLE_RANK, 0)  # type: ignore[return-value]
    rank = _STABILITY.get(s.group(1).lower(), 0)
    num = int(s.group(2)) if s.group(2) else 0
    return (core, rank, num)  # type: ignore[return-value]


def is_prerelease(v: str) -> bool:
    key = parse_version(v)
    return key is not None and key[1] < STABLE_RANK


def version_gt(a: str, b: str) -> bool:
    """True if version a is strictly newer than b. Unparseable versions never win."""
    ka, kb = parse_version(a), parse_version(b)
    if ka is None or kb is None:
        return False
    return ka > kb


def sort_versions(versions: List[str]) -> List[str]:
    """Newest first; drops dev branches, 'trunk' and anything unparseable."""
    valid = [v for v in versions if not v.lower().startswith("dev-") and parse_version(v)]
    return sorted(valid, key=lambda v: parse_version(v), reverse=True)  # type: ignore[arg-type,return-value]


# ---------------------------------------------------------------------------
# Composer constraints (subset: ^ ~ >= > <= < = != wildcards, AND by space/comma, OR by ||)
# ---------------------------------------------------------------------------

_OP_RE = re.compile(r"^(\^|~|>=|<=|>|<|==|=|!=)?\s*v?(\d{1,9}(?:\.(?:\d{1,9}|\*|x)){0,3})([-@].*)?$", re.IGNORECASE)


def _num_parts(s: str) -> List[str]:
    return s.split(".")


def _key(parts: List[int]) -> VersionKey:
    return (tuple((parts + [0, 0, 0, 0])[:4]), 0, 0)  # type: ignore[return-value]


def _single(term: str):
    """Return (lower, lower_incl, upper, upper_incl, excluded), ("exact", key), or "unsupported"."""
    term = term.strip()
    if term in ("*", ""):
        return (None, True, None, False, None)
    m = _OP_RE.match(term)
    if not m:
        return "unsupported"
    op, ver, suffix = m.group(1) or "", m.group(2), (m.group(3) or "")
    if "dev" in suffix.lower():  # 6.2.x-dev, 1.0-dev branch constraints
        return "unsupported"
    if suffix.startswith("@"):  # stability flag (^1.0@beta): ignore the flag
        suffix = ""
    parts = _num_parts(ver)
    if any(p in ("*", "x", "X") for p in parts):  # 1.2.* wildcard
        fixed = [int(p) for p in parts[: next(i for i, p in enumerate(parts) if p in ("*", "x", "X"))]]
        if not fixed:
            return (None, True, None, False, None)
        upper = fixed[:-1] + [fixed[-1] + 1]
        return (_key(fixed), True, _key(upper), False, None)
    nums = [int(p) for p in parts]
    low = _key(nums)
    if op == "^":
        idx = next((i for i, n in enumerate(nums) if n != 0), len(nums) - 1)
        upper = nums[: idx + 1]
        upper[idx] += 1
        return (low, True, _key(upper), False, None)
    if op == "~":
        if len(nums) == 1:
            return (low, True, _key([nums[0] + 1]), False, None)
        upper = nums[:-1]
        upper[-1] += 1
        return (low, True, _key(upper), False, None)
    if op == ">=":
        return (low, True, None, False, None)
    if op == ">":
        return (low, False, None, False, None)
    if op == "<=":
        return (None, True, low, True, None)
    if op == "<":
        return (None, True, low, False, None)
    if op == "!=":
        return (None, True, None, False, low)
    # exact ("1.2", "=1.2", "==1.2", "1.2.0-rc.2")
    if suffix:
        exact = parse_version(ver + suffix)
        if exact is None:
            return "unsupported"
        return ("exact", exact)
    return (low, True, low, True, None)


def _satisfies_term(vkey: VersionKey, term) -> bool:
    if term[0] == "exact":
        return vkey == term[1]
    lo, lo_inc, hi, hi_inc, excl = term
    core = (vkey[0], 0, 0) if vkey[1] >= STABLE_RANK else vkey
    if lo is not None and (core < lo or (core == lo and not lo_inc)):
        return False
    if hi is not None:
        # upper bounds compare on the numeric core only (Composer's '<2.0' excludes 2.0-beta too)
        if hi_inc:
            if vkey[0] > hi[0]:
                return False
        elif vkey[0] >= hi[0]:
            return False
    if excl is not None and vkey[0] == excl[0]:
        return False
    return True


def parse_constraint(constraint: str):
    """Return a list of OR-alternatives, each a list of AND-terms; None if unsupported."""
    if len(constraint) > MAX_CONSTRAINT_LEN:  # real constraints are short; avoids regex blow-ups
        return None
    tokens = constraint.split()
    if len(tokens) >= 3 and tokens[-2].lower() == "as":  # inline alias "1.2 as 1.1"
        tokens = tokens[:-2]
    constraint = " ".join(tokens)
    if not constraint or constraint.lower().startswith("dev-") or "#" in constraint:
        return None
    alts = []
    for alt in re.split(r"\s*\|\|?\s*", constraint):
        hy = re.fullmatch(r"\s*v?(\d{1,9}(?:\.\d{1,9}){0,3})\s+-\s+v?(\d{1,9}(?:\.\d{1,9}){0,3})\s*", alt)
        if hy:  # hyphen range "1.0 - 2.0" (partial upper bound "1.0 - 2" means < 3.0)
            lo_n = [int(x) for x in hy.group(1).split(".")]
            hi_n = [int(x) for x in hy.group(2).split(".")]
            if len(hi_n) >= 3:
                alts.append([(_key(lo_n), True, _key(hi_n), True, None)])
            else:
                nxt = hi_n[:-1] + [hi_n[-1] + 1]
                alts.append([(_key(lo_n), True, _key(nxt), False, None)])
            continue
        # join operators separated from their version by spaces (">= 1.0")
        alt = re.sub(r"(>=|<=|>|<|!=|==|=|\^|~)\s+", r"\1", alt)
        terms = []
        for raw in re.split(r"[\s,]+", alt.strip()):
            if not raw:
                continue
            t = _single(raw)
            if t == "unsupported":
                return None
            terms.append(t)
        alts.append(terms or [(None, True, None, False, None)])
    return alts


def satisfies(version: str, constraint: str) -> Optional[bool]:
    """Does version satisfy the Composer constraint? None if either can't be parsed."""
    vkey = parse_version(version)
    alts = parse_constraint(constraint)
    if vkey is None or alts is None:
        return None
    return any(all(_satisfies_term(vkey, t) for t in alt) for alt in alts)


def constraint_lower_bound(constraint: str) -> Optional[str]:
    """Highest lower bound across OR-alternatives (best guess of the installed version)."""
    alts = parse_constraint(constraint)
    if not alts:
        return None
    best: Optional[VersionKey] = None
    for alt in alts:
        for term in alt:
            lo = term[1] if term[0] == "exact" else term[0]
            if lo is not None and (best is None or lo > best):
                best = lo
    if best is None:
        return None
    core = list(best[0])
    while len(core) > 2 and core[-1] == 0:
        core.pop()
    return ".".join(str(n) for n in core)
