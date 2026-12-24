from datetime import date
from types import SimpleNamespace

import pytest

from app.scope import ScopeError, check_target, engagement_status, normalise

ENG = SimpleNamespace(start_date=date(2026, 12, 14), end_date=date(2026, 12, 18))
DURING = date(2026, 12, 16)


def scope(*items):
    return [SimpleNamespace(value=str(normalise(v))) for v in items]


ENTRIES = scope(
    "https://Portal.Example.test/",
    "https://shop.example.test/app",
    "api.example.test",
    "198.51.100.7",
    "203.0.113.0/28",
)


@pytest.mark.parametrize("value,expected", [
    ("HTTPS://Portal.Example.Test/", "https://portal.example.test"),
    ("https://portal.example.test:443/", "https://portal.example.test"),
    ("http://portal.example.test:80//admin//", "http://portal.example.test/admin"),
    ("https://portal.example.test:8443", "https://portal.example.test:8443"),
    ("API.example.test.", "api.example.test"),
    ("203.0.113.5", "203.0.113.5"),
    ("203.0.113.5/24", "203.0.113.0/24"),
    ("203.0.113.5/32", "203.0.113.5"),
    ("http://[2001:db8::1]:8080/", "http://[2001:db8::1]:8080"),
])
def test_normalise(value, expected):
    assert str(normalise(value)) == expected


@pytest.mark.parametrize("value", [
    "", "ftp://example.test", "https://user:pw@example.test", "https://example.test/?q=1",
    "example.test:8443", "not a host", "-bad-.example", "https://example.test:99999", "300.1.1.1/24",
])
def test_normalise_rejects(value):
    with pytest.raises(ScopeError):
        normalise(value)


@pytest.mark.parametrize("target", [
    "https://portal.example.test",
    "HTTPS://PORTAL.example.test/login",
    "https://shop.example.test/app/cart",
    "api.example.test",
    "https://api.example.test:8443/v1",
    "http://198.51.100.7:8080",
    "203.0.113.4",
    "203.0.113.0/29",
    "https://203.0.113.9",
])
def test_in_scope(target):
    assert check_target(ENG, ENTRIES, target, DURING).allowed


@pytest.mark.parametrize("target", [
    "portal.example.test",                    # a URL entry doesn't allow scanning the whole host
    "http://portal.example.test",             # different scheme and port
    "https://portal.example.test:8443",       # different port
    "https://shop.example.test/application",  # path prefix must match on a boundary
    "https://shop.example.test",
    "other.example.test",
    "203.0.113.16",
    "203.0.113.0/24",                         # wider than the scoped network
    "https://www.api.example.test",
])
def test_out_of_scope(target):
    result = check_target(ENG, ENTRIES, target, DURING)
    assert not result.allowed
    assert result.reason.startswith("Not in scope")


def test_dates():
    before = check_target(ENG, ENTRIES, "api.example.test", date(2026, 12, 13))
    after = check_target(ENG, ENTRIES, "api.example.test", date(2026, 12, 19))
    assert not before.allowed and "hasn't started" in before.reason
    assert not after.allowed and "ended" in after.reason
    assert check_target(ENG, ENTRIES, "api.example.test", date(2026, 12, 14)).allowed
    assert check_target(ENG, ENTRIES, "api.example.test", date(2026, 12, 18)).allowed


def test_invalid_target_reason():
    result = check_target(ENG, ENTRIES, "ftp://x.test", DURING)
    assert not result.allowed and result.reason.startswith("Invalid target")


def test_engagement_status():
    assert engagement_status(ENG, date(2026, 12, 16)) == ("Day 3 of 5", "ok")
    assert engagement_status(ENG, date(2026, 12, 13)) == ("Starts in 1 day", "pending")
    assert engagement_status(ENG, date(2026, 12, 19)) == ("Ended", "ended")


def test_normalise_is_cached():
    """The Run page parses the same scope entries thousands of times, which took seconds on a large scope."""
    normalise.cache_clear()
    for _ in range(50):
        normalise("https://portal.example.test/app")
    assert normalise.cache_info().misses == 1
    for _ in range(2):      # an invalid entry is refused every time
        with pytest.raises(ScopeError):
            normalise("ftp://portal.example.test")
