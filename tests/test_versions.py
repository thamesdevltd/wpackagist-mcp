import pytest

from wpackagist_mcp.versions import (
    constraint_lower_bound,
    is_prerelease,
    parse_version,
    satisfies,
    sort_versions,
    version_gt,
)


@pytest.mark.parametrize(
    "newer, older",
    [
        ("2.0.0", "1.9.9"),
        ("1.0.0", "1.0.0-beta"),
        ("1.0.0-rc1", "1.0.0-beta2"),
        ("1.0.0-beta.2", "1.0.0-beta.1"),
        ("1.0.0-beta", "1.0.0-alpha"),
        ("16.5.2", "16.5"),
        ("16.6", "16.6-a.1"),
        ("1.10", "1.9"),
        ("1.10beta", "1.2"),
        ("V2.0", "1.0"),
        ("1.0.0.1", "1.0"),
    ],
)
def test_ordering(newer, older):
    assert version_gt(newer, older)
    assert not version_gt(older, newer)


@pytest.mark.parametrize("a, b", [("1.6", "1.6.0"), ("2", "2.0.0.0"), ("v1.0", "1.0")])
def test_trailing_zeros_equal(a, b):
    assert parse_version(a) == parse_version(b)
    assert not version_gt(a, b) and not version_gt(b, a)


def test_prerelease_detection():
    for v in ["16.6-a.1", "3.1.0-beta1", "11.4.0-rc.2", "1.0-dev1", "2.0alpha"]:
        assert is_prerelease(v), v
    for v in ["1.0", "5.7.2", "1.0-patch1"]:
        assert not is_prerelease(v), v


def test_sort_drops_non_versions():
    assert sort_versions(["1.0", "trunk", "dev-master", "2.0", "1.5-beta"]) == ["2.0", "1.5-beta", "1.0"]


@pytest.mark.parametrize(
    "version, constraint, expected",
    [
        ("9.5.0", "^9.0", True),
        ("10.0.0", "^9.0", False),
        ("0.3.9", "^0.3", True),
        ("0.4.0", "^0.3", False),
        ("8.4.9", "~8.4.0", True),
        ("8.5.0", "~8.4.0", False),
        ("8.9", "~8.4", True),
        ("9.0", "~8.4", False),
        ("1.6", "1.6.0", True),
        ("1.7", "1.6", False),
        ("5.0", "*", True),
        ("1.2.9", "1.2.*", True),
        ("1.3.0", "1.2.*", False),
        ("16.5", "~8.4.0 || ^16.0", True),
        ("2.5", ">=2.0 <3.0", True),
        ("3.0", ">=2.0, <3.0", False),
        ("2.0", "!=2.0", False),
        ("5.7.2", "^5", True),
    ],
)
def test_satisfies(version, constraint, expected):
    assert satisfies(version, constraint) is expected


def test_satisfies_unsupported():
    assert satisfies("1.0", "dev-trunk") is None


@pytest.mark.parametrize(
    "constraint, expected",
    [("^9.0", "9.0"), ("~8.4.0", "8.4"), ("^5", "5.0"), ("~8.4.0 || ^16.0", "16.0"), ("*", None), (">=1.2.3", "1.2.3")],
)
def test_lower_bound(constraint, expected):
    assert constraint_lower_bound(constraint) == expected


@pytest.mark.parametrize(
    "version, constraint, expected",
    [
        ("10.5.3", "9.0 - 10.5", True),   # partial upper bound -> < 10.6
        ("10.6.0", "9.0 - 10.5", False),
        ("11.4.1", "9.0 - 10.5", False),
        ("2.0.1", "1.0 - 2.0.0", False),  # full upper bound is inclusive
        ("2.0.0", "1.0 - 2.0.0", True),
        ("9.2.1", "9.2.1 as 9.2.0", True),
        ("11.4.0", "11.4.0-rc.2", False),  # exact pre-release pin
        ("11.4.0-rc.2", "11.4.0-rc.2", True),
        ("1.5", "^1.0@beta", True),
    ],
)
def test_satisfies_extended(version, constraint, expected):
    assert satisfies(version, constraint) is expected


@pytest.mark.parametrize("c", ["dev-trunk", "6.2.x-dev", "dev-master#abc123"])
def test_dev_constraints_unsupported(c):
    assert satisfies("1.0", c) is None
    assert constraint_lower_bound(c) is None


def test_huge_numbers_do_not_raise():
    assert parse_version("1" * 5000) is None
    assert satisfies("1.0", ">=" + "1" * 5000) is None
    assert not version_gt("1" * 5000, "1.0")


def test_long_constraints_are_fast_and_unsupported():
    import time

    t = time.perf_counter()
    for s in ["1" + " " * 400_000 + "x", "1 " * 200_000, " as" * 100_000]:
        assert satisfies("1.0", s) is None
    assert time.perf_counter() - t < 1.0


def test_server_json_version_matches_package():
    import json
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parents[1]
    pkg = re.search(r'^version = "([^"]+)"', (root / "pyproject.toml").read_text(), re.M).group(1)
    srv = json.loads((root / "server.json").read_text())
    assert srv["version"] == pkg
    assert all(p["version"] == pkg for p in srv["packages"])
