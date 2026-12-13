import socket
import pytest

import security_hardening as sh


@pytest.mark.parametrize("value, expected", [
    ("example.com", "example.com"),
    ("https://example.com/", "example.com"),
    ("EXAMPLE.CO.UG", "example.co.ug"),
    ("https://xn--bcher-kva.example", "xn--bcher-kva.example"),
])
def test_normalize_domain_accepts_valid_hosts(value, expected):
    assert sh.normalize_domain(value) == expected


@pytest.mark.parametrize("value", [
    "", "localhost", "127.0.0.1", "https://user:pass@example.com",
    "https://example.com:8443", "https://example.com/path",
    "https://example.com/?q=x", "ftp://example.com", "-bad.example.com",
])
def test_normalize_domain_rejects_unsafe_or_ambiguous_inputs(value):
    with pytest.raises(ValueError):
        sh.normalize_domain(value)


def test_resolve_public_addresses_rejects_private_dns(monkeypatch):
    monkeypatch.setattr(sh.socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))
    ])
    with pytest.raises(ValueError, match="non-public"):
        sh.resolve_public_addresses("example.com", 443)


def test_resolve_public_addresses_rejects_mixed_public_and_private(monkeypatch):
    monkeypatch.setattr(sh.socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 443)),
    ])
    with pytest.raises(ValueError, match="non-public"):
        sh.resolve_public_addresses("example.com", 443)


def test_password_hash_round_trip():
    encoded = sh.make_password_hash("correct horse battery staple")
    assert sh.verify_password("correct horse battery staple", encoded)
    assert not sh.verify_password("wrong password", encoded)


def test_password_hash_rejects_short_password():
    with pytest.raises(ValueError):
        sh.make_password_hash("short")


def test_ownership_code_uses_separate_secret_and_normalizes_email():
    a = sh.ownership_code("Example.com", " PERSON@example.com ", "x" * 32)
    b = sh.ownership_code("example.com", "person@example.com", "x" * 32)
    c = sh.ownership_code("example.com", "person@example.com", "y" * 32)
    assert a == b
    assert a != c
    assert a.startswith("afriviper-verify-v2=")


def test_ownership_code_requires_dedicated_secret():
    with pytest.raises(RuntimeError):
        sh.ownership_code("example.com", "a@example.com", "")
