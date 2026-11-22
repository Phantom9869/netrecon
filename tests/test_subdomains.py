"""Tests for subdomain discovery and dangling-CNAME takeover hints."""
from types import SimpleNamespace
from unittest.mock import patch

import dns.resolver
import pytest

from netrecon.models import ReconReport, SubdomainResult
from netrecon.modules import subdomains
from netrecon.report import html_report, json_report


class FakeAnswer(list):
    def __init__(self, values, rdtype):
        if rdtype == "CNAME":
            super().__init__(SimpleNamespace(target=value) for value in values)
        else:
            super().__init__(values)


def _install_resolve(monkeypatch, records):
    """records: name -> {rdtype: [values]}"""

    def resolve(self, name, rdtype):
        entry = records.get(str(name).rstrip("."), {})
        values = entry.get(rdtype)
        if not values:
            raise dns.resolver.NXDOMAIN(qnames=[name])
        return FakeAnswer(values, rdtype)

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)


def test_suffix_match_is_not_a_substring():
    assert subdomains.takeover_hint("user.github.io") == "GitHub Pages — page may be unclaimed"
    assert subdomains.takeover_hint("cdn.amazonaws.com")
    assert subdomains.takeover_hint("evilgithub.io") is None
    assert subdomains.takeover_hint("notamazonaws.com") is None
    assert subdomains.takeover_hint("example.com") is None


def test_live_cname_to_heroku_is_not_a_takeover(monkeypatch):
    records = {
        "app.example.com": {
            "CNAME": ["app.herokuapp.com"],
            "A": ["203.0.113.10"],
        }
    }
    _install_resolve(monkeypatch, records)
    hit = subdomains._probe("app.example.com")
    assert hit is not None
    name, ips, cname, hint = hit
    assert name == "app.example.com"
    assert ips == ["203.0.113.10"]
    assert cname == "app.herokuapp.com"
    assert hint is None


def test_dangling_cname_is_flagged_even_without_an_a_record(monkeypatch):
    records = {
        "blog.example.com": {
            "CNAME": ["orphaned.github.io"],
        }
    }
    _install_resolve(monkeypatch, records)
    hit = subdomains._probe("blog.example.com")
    assert hit is not None
    name, ips, cname, hint = hit
    assert name == "blog.example.com"
    assert ips == []
    assert cname == "orphaned.github.io"
    assert "dangling CNAME" in hint
    assert "GitHub Pages" in hint


def test_run_skips_comments_and_returns_structured_results(tmp_path, monkeypatch, capsys):
    records = {
        "www.example.com": {"A": ["203.0.113.10"]},
        "blog.example.com": {"CNAME": ["gone.netlify.app"]},
        "mail.example.com": {"AAAA": ["2001:db8::1"]},
    }
    _install_resolve(monkeypatch, records)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("# comment\nwww\n\nblog\nWWW\nmail\n")
    result = subdomains.run("example.com", wordlist=wordlist, threads=2)
    assert result.found["www.example.com"] == ["203.0.113.10"]
    assert result.found["mail.example.com"] == ["2001:db8::1"]
    assert "blog.example.com" not in result.found
    assert "blog.example.com" in result.takeovers
    assert "Netlify" in result.takeovers["blog.example.com"]
    out = capsys.readouterr().out
    assert "TAKEOVER?" in out


def test_missing_wordlist_and_bad_threads(tmp_path):
    with pytest.raises(FileNotFoundError):
        subdomains.run("example.com", wordlist=tmp_path / "missing.txt")
    existing = tmp_path / "words.txt"
    existing.write_text("www\n")
    with pytest.raises(ValueError, match="threads"):
        subdomains.run("example.com", wordlist=existing, threads=0)


def test_report_includes_takeover_hints(tmp_path, capsys):
    report = ReconReport(target="example.com")
    report.subdomains = ["www.example.com", "blog.example.com"]
    report.subdomain_ips = {"www.example.com": ["203.0.113.10"]}
    report.subdomain_takeovers = {
        "blog.example.com": "GitHub Pages — dangling CNAME → gone.github.io"
    }
    report.summary()
    out = capsys.readouterr().out
    assert "Takeovers  : 1 possible" in out

    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"
    json_report.save(report, json_path)
    html_report.save(report, html_path)
    data = __import__("json").loads(json_path.read_text())
    assert data["subdomains"] == ["www.example.com", "blog.example.com"]
    assert data["subdomain_ips"]["www.example.com"] == ["203.0.113.10"]
    assert "gone.github.io" in data["subdomain_takeovers"]["blog.example.com"]
    html = html_path.read_text()
    assert "gone.github.io" in html
    assert "www.example.com" in html


def test_scan_records_takeovers(monkeypatch, capsys):
    from netrecon.cli import build_parser
    from netrecon import cli

    payload = SubdomainResult(
        found={"www.example.com": ["203.0.113.10"]},
        takeovers={"blog.example.com": "dangling CNAME → gone.github.io"},
    )
    monkeypatch.setattr(cli.subdomains, "run", lambda *a, **k: payload)
    monkeypatch.setattr(cli.dns_enum, "run", lambda *a, **k: None)
    args = build_parser().parse_args(["scan", "example.com", "--subdomains"])
    # Avoid running other modules: --subdomains only. cmd_scan should set fields.
    # But summary will still run. Capture via a thin wrapper.
    report_box = {}

    orig = cli.ReconReport

    class Tracking(orig):
        def summary(self):
            report_box["report"] = self
            return orig.summary(self)

    monkeypatch.setattr(cli, "ReconReport", Tracking)
    args.func(args)
    report = report_box["report"]
    assert "www.example.com" in report.subdomains
    assert "blog.example.com" in report.subdomains
    assert report.subdomain_takeovers["blog.example.com"].startswith("dangling")
    assert report.subdomain_ips["www.example.com"] == ["203.0.113.10"]
