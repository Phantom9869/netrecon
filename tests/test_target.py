"""Tests for target normalization and URL-style input."""
from unittest.mock import MagicMock, patch

import pytest

from netrecon.cli import build_parser
from netrecon.target import parse_target, normalize_host
from netrecon.modules import dns_enum, headers, ssl_check


def test_bare_host_and_trailing_dot():
    parsed = parse_target("Example.COM.")
    assert parsed.host == "example.com"
    assert parsed.port is None
    assert parsed.scheme is None
    assert normalize_host("EXAMPLE.com") == "example.com"


def test_url_strips_scheme_path_and_query():
    parsed = parse_target("https://Example.COM:8443/app/admin?q=1#top")
    assert parsed.host == "example.com"
    assert parsed.port == 8443
    assert parsed.scheme == "https"
    assert parsed.http_url() == "https://example.com:8443"


def test_http_subdomain_is_not_treated_as_a_scheme():
    parsed = parse_target("http.example.com")
    assert parsed.host == "http.example.com"
    assert parsed.scheme is None
    assert parsed.http_url() == "https://http.example.com"


def test_default_http_ports_are_omitted_from_url():
    assert parse_target("http://example.com:80").http_url() == "http://example.com"
    assert parse_target("https://example.com:443").http_url() == "https://example.com"
    assert parse_target("http://example.com:8080").http_url() == "http://example.com:8080"


def test_ipv4_and_ipv6():
    assert parse_target("192.0.2.1:8080").host == "192.0.2.1"
    assert parse_target("192.0.2.1:8080").port == 8080
    parsed = parse_target("[2001:db8::1]:8443")
    assert parsed.host == "2001:db8::1"
    assert parsed.port == 8443
    assert parsed.http_url() == "https://[2001:db8::1]:8443"
    assert parse_target("2001:db8::1").host == "2001:db8::1"


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "https://user:pass@example.com",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "//example.com",
        "example.com/foo bar",
        "example.com:99999",
        ".",
        "..",
        "http://",
    ],
)
def test_invalid_targets_are_rejected(target):
    with pytest.raises(ValueError):
        parse_target(target)


def test_headers_uses_https_for_http_subdomain(monkeypatch):
    seen = {}

    def fake_get(url, **kwargs):
        seen["url"] = url
        resp = MagicMock()
        resp.headers = {}
        return resp

    monkeypatch.setattr("requests.get", fake_get)
    headers.run("http.example.com")
    assert seen["url"] == "https://http.example.com"


def test_headers_keeps_explicit_http_scheme(monkeypatch):
    seen = {}

    def fake_get(url, **kwargs):
        seen["url"] = url
        resp = MagicMock()
        resp.headers = {}
        return resp

    monkeypatch.setattr("requests.get", fake_get)
    headers.run("http://example.com:8080/app")
    assert seen["url"] == "http://example.com:8080"


def test_headers_rejects_credentials_without_requesting(monkeypatch):
    monkeypatch.setattr("requests.get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network used")))
    result = headers.run("https://user:pass@example.com")
    assert "error" in result.details
    assert result.grade == "F"


def test_dns_strips_url_wrapper(monkeypatch):
    seen = {}

    def fake_query(resolver, target, qtype):
        seen.setdefault("names", []).append(target)
        return []

    monkeypatch.setattr(dns_enum, "_query", fake_query)
    dns_enum.run("https://Example.COM/path")
    assert set(seen["names"]) == {"example.com", "_dmarc.example.com"}


def test_ssl_uses_port_from_url(monkeypatch):
    seen = {}

    ssock = MagicMock()
    ssock.getpeercert.return_value = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test"),),),
        "notAfter": "Dec  1 00:00:00 2027 GMT",
        "subjectAltName": (("DNS", "example.com"),),
    }
    ssock.version.return_value = "TLSv1.3"
    ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    ssock.__enter__.return_value = ssock
    ssock.__exit__.return_value = False

    def fake_handshake(host, port, *, verify):
        seen["host"] = host
        seen["port"] = port
        return ssock

    monkeypatch.setattr(ssl_check, "_handshake", fake_handshake)
    result = ssl_check.run("https://Example.COM:8443", port=443)
    assert seen == {"host": "example.com", "port": 8443}
    assert result.valid is True


def test_cli_scan_keeps_http_scheme_for_web(monkeypatch):
    from netrecon import cli
    from netrecon.models import SubdomainResult, WebExposureResult

    seen = {}
    monkeypatch.setattr(cli.web_exposure, "run", lambda target, **k: seen.update(web=target) or WebExposureResult())
    monkeypatch.setattr(cli.headers, "run", lambda target, **k: seen.update(headers=target) or None)
    monkeypatch.setattr(cli.dns_enum, "run", lambda *a, **k: None)
    monkeypatch.setattr(cli.ssl_check, "run", lambda *a, **k: None)
    monkeypatch.setattr(cli.whois_lookup, "run", lambda *a, **k: None)
    monkeypatch.setattr(cli.subdomains, "run", lambda *a, **k: SubdomainResult())
    monkeypatch.setattr(cli.port_scan, "run", lambda *a, **k: [])

    args = build_parser().parse_args(["scan", "http://example.com:8080/app", "--headers", "--web-exposure"])
    args.func(args)
    assert seen["headers"] == "http://example.com:8080"
    assert seen["web"] == "http://example.com:8080/app"
