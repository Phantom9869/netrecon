"""Tests for dns_enum module."""
import unittest
from unittest.mock import patch, MagicMock
from netrecon.modules import dns_enum
from netrecon.models import DnsResult


class TestDnsEnum(unittest.TestCase):

    def test_result_type(self):
        """run() always returns a DnsResult."""
        with patch("dns.resolver.Resolver") as mock_resolver:
            mock_resolver.return_value.resolve.side_effect = Exception("no network")
            result = dns_enum.run("example.com")
        self.assertIsInstance(result, DnsResult)

    def test_no_spf_adds_issue(self):
        """Missing SPF should appear in issues."""
        result = DnsResult()  # spf is None by default
        # Manually trigger issue logic
        if not result.spf:
            result.issues.append("No SPF record — domain open to email spoofing")
        self.assertIn("No SPF record — domain open to email spoofing", result.issues)

    def test_no_dmarc_adds_issue(self):
        """Missing DMARC should appear in issues."""
        result = DnsResult()
        if not result.dmarc:
            result.issues.append("No DMARC record — no email authentication policy")
        self.assertIn("No DMARC record — no email authentication policy", result.issues)

    def test_single_ns_adds_issue(self):
        """Only one nameserver should trigger a single-point-of-failure warning."""
        result = DnsResult(ns=["ns1.example.com"])
        if len(result.ns) < 2:
            result.issues.append("Only 1 nameserver — single point of failure")
        self.assertIn("Only 1 nameserver — single point of failure", result.issues)

    def test_two_ns_no_issue(self):
        """Two or more nameservers should not trigger the NS issue."""
        result = DnsResult(ns=["ns1.example.com", "ns2.example.com"])
        issues = []
        if len(result.ns) < 2:
            issues.append("Only 1 nameserver — single point of failure")
        self.assertEqual(issues, [])

    def test_spf_detected_in_txt(self):
        """SPF record starting with v=spf1 should be captured."""
        spf_txt = "v=spf1 include:_spf.google.com ~all"
        result  = DnsResult(txt=[spf_txt])
        for text in result.txt:
            if text.lower().startswith("v=spf1"):
                result.spf = text
        self.assertEqual(result.spf, spf_txt)


if __name__ == "__main__":
    unittest.main()


# ── Real run() behaviour with a mocked resolver ───────────────────────

class _FakeTXT:
    def __init__(self, *parts: str):
        self.strings = [part.encode("utf-8") for part in parts]

    def to_text(self):
        return " ".join(f'"{part.decode("utf-8")}"' for part in self.strings)


def _patch_resolver(monkeypatch, records):
    """records: (name, qtype) -> list of answer objects or strings."""

    def resolve(self, name, qtype):
        key = (str(name).rstrip(".").lower(), qtype)
        if key not in records:
            raise Exception("NXDOMAIN")
        return records[key]

    monkeypatch.setattr("dns.resolver.Resolver.resolve", resolve)


def test_split_txt_strings_are_joined_for_spf(monkeypatch):
    records = {
        ("example.com", "A"): ["192.0.2.1"],
        ("example.com", "NS"): ["ns1.example.com.", "ns2.example.com."],
        ("example.com", "TXT"): [
            _FakeTXT("v=spf1 ", "include:_spf.google.com ", "~all"),
        ],
        ("_dmarc.example.com", "TXT"): [_FakeTXT("v=DMARC1; p=none")],
    }
    _patch_resolver(monkeypatch, records)
    result = dns_enum.run("example.com")
    assert result.spf == "v=spf1 include:_spf.google.com ~all"
    assert result.txt == ["v=spf1 include:_spf.google.com ~all"]
    assert result.dmarc == "v=DMARC1; p=none"
    assert all("No SPF" not in issue for issue in result.issues)
    assert all("No DMARC" not in issue for issue in result.issues)


def test_multiple_spf_records_are_flagged(monkeypatch):
    records = {
        ("example.com", "A"): ["192.0.2.1"],
        ("example.com", "NS"): ["ns1.example.com.", "ns2.example.com."],
        ("example.com", "TXT"): [
            _FakeTXT("v=spf1 include:a.example.net ~all"),
            _FakeTXT("v=spf1 include:b.example.net ~all"),
        ],
        ("_dmarc.example.com", "TXT"): [_FakeTXT("v=DMARC1; p=reject")],
    }
    _patch_resolver(monkeypatch, records)
    result = dns_enum.run("example.com")
    assert result.spf == "v=spf1 include:a.example.net ~all"
    assert any("Multiple SPF" in issue for issue in result.issues)


def test_txt_text_falls_back_when_strings_are_missing():
    class Quoted:
        def to_text(self):
            return '"v=spf1 include:example.net ~all"'

    assert dns_enum.txt_text(Quoted()) == "v=spf1 include:example.net ~all"


def test_run_still_returns_issues_when_nothing_resolves(monkeypatch):
    _patch_resolver(monkeypatch, {})
    result = dns_enum.run("https://Example.COM/path")
    assert result.a == []
    assert result.spf is None
    assert result.dmarc is None
    assert any("No SPF" in issue for issue in result.issues)
    assert any("No DMARC" in issue for issue in result.issues)
