from types import SimpleNamespace

import pytest

from nexus.config import Settings
from nexus.core.scope import ScopeError, check_scope, parse_target

S = Settings()


def T(value, id=1, sub=False, prod=False):
    return SimpleNamespace(id=id, kind="", value=value, include_subdomains=sub, is_production=prod)


@pytest.mark.parametrize("raw,kind,norm", [
    ("192.168.1.10", "ip", "192.168.1.10"),
    ("192.168.1.0/24", "cidr", "192.168.1.0/24"),
    ("192.168.1.7/24", "cidr", "192.168.1.0/24"),
    ("10.0.0.5/32", "ip", "10.0.0.5"),
    ("Example.COM.", "domain", "example.com"),
    ("https://app.example.com/login?x=1", "url", "https://app.example.com/login?x=1"),
    ("http://10.0.0.2:8080", "url", "http://10.0.0.2:8080/"),
    ("2001:db8::1", "ip", "2001:db8::1"),
])
def test_parse_valid(raw, kind, norm):
    t = parse_target(raw, S)
    assert t.kind == kind and t.value == norm


@pytest.mark.parametrize("raw", [
    "", "-oX /etc/passwd", "192.168.1.1;rm -rf /", "a b", "example.com,evil.com", "$(id)", "`id`",
    "192.168.1.1-50", "*.example.com", "8.8.0.0/16", "10.0.0.0/8", "224.0.0.1", "0.0.0.0",
    "ftp://example.com", "http://user:pass@example.com/", "nodot", "exa_mple.com",
])
def test_parse_rejects(raw):
    with pytest.raises(ScopeError):
        parse_target(raw, S)


def test_cidr_containment():
    auth = [T("192.168.1.0/24")]
    assert check_scope("192.168.1.50", auth, S).allowed
    assert check_scope("192.168.1.128/25", auth, S).allowed
    assert not check_scope("192.168.2.1", auth, S).allowed
    assert not check_scope("192.168.0.0/23", auth, S).allowed


def test_domain_and_subdomains():
    assert check_scope("example.com", [T("example.com")], S).allowed
    assert not check_scope("api.example.com", [T("example.com")], S).allowed
    assert check_scope("api.example.com", [T("example.com", sub=True)], S).allowed
    assert not check_scope("evilexample.com", [T("example.com", sub=True)], S).allowed
    assert check_scope("https://api.example.com/x", [T("example.com", sub=True)], S).allowed


def test_url_scope_limits_path_and_port():
    auth = [T("https://app.example.com/shop/")]
    assert check_scope("https://app.example.com/shop/cart", auth, S).allowed
    assert not check_scope("https://app.example.com/admin", auth, S).allowed
    assert not check_scope("http://app.example.com/shop/", auth, S).allowed
    assert not check_scope("https://app.example.com:8443/shop/", auth, S).allowed


def test_empty_scope_denied_and_production_flag():
    assert not check_scope("192.168.1.1", [], S).allowed
    d = check_scope("10.1.1.1", [T("10.1.1.0/24", id=7, prod=True)], S)
    assert d.allowed and d.matched_target_id == 7 and d.is_production
