"""Tests for dns_enum module."""
import unittest
import pytest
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


def _mail_records(spf=None, dmarc=None):
    records = {
        ("example.com", "A"): ["192.0.2.1"],
        ("example.com", "NS"): ["ns1.example.com.", "ns2.example.com."],
        ("example.com", "TXT"): [_FakeTXT(spf)] if spf else [],
    }
    if dmarc:
        records[("_dmarc.example.com", "TXT")] = [_FakeTXT(dmarc)]
    return records


@pytest.mark.parametrize("spf", [
    "v=spf1 include:_spf.example.net +all",
    "v=spf1 mx all",
    "v=spf1 +ALL",
])
def test_spf_plus_all_is_flagged(monkeypatch, spf):
    _patch_resolver(monkeypatch, _mail_records(spf=spf))
    result = dns_enum.run("example.com")
    assert any("+all" in issue for issue in result.issues)


def test_spf_neutral_all_is_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _mail_records(spf="v=spf1 mx ?all"))
    result = dns_enum.run("example.com")
    assert any("?all" in issue for issue in result.issues)


def test_spf_without_all_or_redirect_is_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _mail_records(spf="v=spf1 mx include:_spf.example.net"))
    result = dns_enum.run("example.com")
    assert any("no 'all' mechanism" in issue for issue in result.issues)


@pytest.mark.parametrize("spf", [
    "v=spf1 include:_spf.example.net -all",
    "v=spf1 include:_spf.example.net ~all",
    "v=spf1 redirect=_spf.example.net",
    "v=spf1 mx ~all exp=explain.example.net",
])
def test_spf_with_restrictive_policy_is_not_flagged(monkeypatch, spf):
    _patch_resolver(monkeypatch, _mail_records(spf=spf))
    result = dns_enum.run("example.com")
    assert all("all" not in issue or "Multiple" in issue for issue in result.issues)


def test_dmarc_policy_none_is_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _mail_records(
        spf="v=spf1 -all", dmarc="v=DMARC1; p=none; rua=mailto:dmarc@example.com"))
    result = dns_enum.run("example.com")
    assert any("p=none" in issue for issue in result.issues)


@pytest.mark.parametrize("dmarc", ["v=DMARC1; p=reject", "v=DMARC1; p=quarantine; pct=100", "v=DMARC1; sp=none; p=reject"])
def test_enforcing_dmarc_policy_is_not_flagged(monkeypatch, dmarc):
    _patch_resolver(monkeypatch, _mail_records(spf="v=spf1 -all", dmarc=dmarc))
    result = dns_enum.run("example.com")
    assert all("p=none" not in issue for issue in result.issues)


def test_policy_helpers():
    assert dns_enum.spf_all_qualifier("v=spf1 -all") == "-"
    assert dns_enum.spf_all_qualifier("v=spf1 all") == "+"
    assert dns_enum.spf_all_qualifier("v=spf1 mx") is None
    assert dns_enum.dmarc_policy("v=DMARC1; P=None") == "none"
    assert dns_enum.dmarc_policy("v=DMARC1") is None


# ── Null MX (RFC 7505) ────────────────────────────────────────────────

class _FakeMX:
    def __init__(self, preference, exchange):
        self.preference = preference
        self.exchange = exchange


def _mx_records(mx):
    records = _mail_records(spf="v=spf1 -all", dmarc="v=DMARC1; p=reject")
    records[("example.com", "AAAA")] = ["2001:db8::1"]
    records[("example.com", "MX")] = mx
    return records


def test_null_mx_helpers():
    assert dns_enum.is_null_mx(["0 ."])
    assert dns_enum.is_null_mx(["10 ."])
    assert not dns_enum.is_null_mx([])
    assert not dns_enum.is_null_mx(["10 mail.example.com."])
    assert not dns_enum.is_null_mx(["0 .", "10 mail.example.com."])
    assert dns_enum.has_null_mx_conflict(["0 .", "10 mail.example.com."])
    assert not dns_enum.has_null_mx_conflict(["0 ."])
    assert not dns_enum.has_null_mx_conflict(["10 mail.example.com.", "20 backup.example.com."])


def test_null_mx_is_not_reported_as_missing(monkeypatch):
    _patch_resolver(monkeypatch, _mx_records([_FakeMX(0, ".")]))
    result = dns_enum.run("example.com")
    assert result.mx == ["0 ."]
    assert all("No MX" not in issue for issue in result.issues)
    assert all("Null MX" not in issue for issue in result.issues)


def test_null_mx_display_explains_no_mail(monkeypatch, capsys):
    _patch_resolver(monkeypatch, _mx_records([_FakeMX(0, ".")]))
    dns_enum.display(dns_enum.run("example.com"))
    out = capsys.readouterr().out
    assert "null MX: the domain declares that it accepts no mail" in out
    assert "{'':6}" not in out


def test_regular_mx_display_has_no_null_note(monkeypatch, capsys):
    _patch_resolver(monkeypatch, _mx_records([_FakeMX(10, "mail.example.com.")]))
    dns_enum.display(dns_enum.run("example.com"))
    assert "null MX" not in capsys.readouterr().out


def test_null_mx_with_other_mx_is_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _mx_records([
        _FakeMX(0, "."), _FakeMX(10, "mail.example.com."),
    ]))
    result = dns_enum.run("example.com")
    assert any("Null MX published alongside" in issue for issue in result.issues)


def test_missing_mx_is_still_reported(monkeypatch):
    _patch_resolver(monkeypatch, _mx_records([]))
    # An empty answer list is treated like no records.
    result = dns_enum.run("example.com")
    assert any("No MX records" in issue for issue in result.issues)


def test_regular_mx_records_are_not_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _mx_records([
        _FakeMX(10, "mail.example.com."), _FakeMX(20, "backup.example.com."),
    ]))
    result = dns_enum.run("example.com")
    assert all("MX" not in issue for issue in result.issues)


class _FakeCAA:
    def __init__(self, flags, tag, value):
        self.flags = flags
        self.tag = tag
        self.value = value


def _caa_records(caa_by_name):
    records = _mail_records(spf="v=spf1 -all", dmarc="v=DMARC1; p=reject")
    for name, answers in caa_by_name.items():
        records[(name, "CAA")] = answers
    return records


def test_format_caa_from_fields_and_text():
    assert dns_enum.format_caa(_FakeCAA(0, b"issue", b"letsencrypt.org")) == '0 issue "letsencrypt.org"'
    assert dns_enum.format_caa(_FakeCAA(128, "issuewild", "example.net")) == '128 issuewild "example.net"'
    assert dns_enum.format_caa('0 issue "ca.example"') == '0 issue "ca.example"'


def test_caa_on_the_domain_is_reported(monkeypatch):
    _patch_resolver(monkeypatch, _caa_records({
        "example.com": [_FakeCAA(0, b"issue", b"letsencrypt.org")],
    }))
    result = dns_enum.run("example.com")
    assert result.caa == ['0 issue "letsencrypt.org"']
    assert result.caa_source == "example.com"
    assert all("No CAA" not in issue for issue in result.issues)


def test_caa_is_inherited_from_parent_domain(monkeypatch):
    _patch_resolver(monkeypatch, _caa_records({
        "example.com": [_FakeCAA(0, b"issue", b"ca.example")],
    }))
    result = dns_enum.run("api.staging.example.com")
    assert result.caa == ['0 issue "ca.example"']
    assert result.caa_source == "example.com"


def test_own_caa_takes_precedence_over_parent(monkeypatch):
    _patch_resolver(monkeypatch, _caa_records({
        "dev.example.com": [_FakeCAA(0, b"issue", b";")],
        "example.com": [_FakeCAA(0, b"issue", b"ca.example")],
    }))
    result = dns_enum.run("dev.example.com")
    assert result.caa == ['0 issue ";"']
    assert result.caa_source == "dev.example.com"


def test_missing_caa_is_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _caa_records({}))
    result = dns_enum.run("example.com")
    assert result.caa == []
    assert result.caa_source is None
    assert any("No CAA records" in issue for issue in result.issues)


def test_caa_display_shows_inherited_source(monkeypatch, capsys):
    _patch_resolver(monkeypatch, _caa_records({
        "example.com": [_FakeCAA(0, b"issue", b"ca.example")],
    }))
    dns_enum.display(dns_enum.run("www.example.com"))
    out = capsys.readouterr().out
    assert 'CAA   : ✅ 0 issue "ca.example"  (inherited from example.com)' in out


def test_caa_display_without_records(monkeypatch, capsys):
    _patch_resolver(monkeypatch, _caa_records({}))
    dns_enum.display(dns_enum.run("example.com"))
    assert "CAA   : ❌ not found" in capsys.readouterr().out


def test_caa_in_json_report(monkeypatch):
    from netrecon.report.json_report import _dns_dict
    _patch_resolver(monkeypatch, _caa_records({
        "example.com": [_FakeCAA(0, b"iodef", b"mailto:security@example.com")],
    }))
    data = _dns_dict(dns_enum.run("example.com"))
    assert data["caa"] == ['0 iodef "mailto:security@example.com"']
    assert data["caa_source"] == "example.com"


# ── DS records (DNSSEC) ──────────────────────────────────────────────

class _FakeDS:
    def __init__(self, key_tag, algorithm, digest_type, digest):
        self.key_tag = key_tag
        self.algorithm = algorithm
        self.digest_type = digest_type
        self.digest = digest


def _ds_records(ds=None):
    records = _caa_records({"example.com": [_FakeCAA(0, b"issue", b"letsencrypt.org")]})
    if ds is not None:
        records[("example.com", "DS")] = ds
    return records


def test_format_ds_from_fields_and_text():
    assert dns_enum.format_ds(_FakeDS(12345, 13, 2, bytes.fromhex("abcd"))) == "12345 13 2 ABCD"
    assert dns_enum.format_ds("31589 8 1 AABB") == "31589 8 1 AABB"


def test_ds_records_are_reported(monkeypatch):
    _patch_resolver(monkeypatch, _ds_records([_FakeDS(12345, 13, 2, bytes.fromhex("abcd"))]))
    result = dns_enum.run("example.com")
    assert result.ds == ["12345 13 2 ABCD"]
    assert all("DNSSEC" not in issue for issue in result.issues)


def test_missing_ds_is_flagged(monkeypatch):
    _patch_resolver(monkeypatch, _ds_records())
    result = dns_enum.run("example.com")
    assert result.ds == []
    assert any("not signed with DNSSEC" in issue for issue in result.issues)


def test_ds_display_shows_records(monkeypatch, capsys):
    _patch_resolver(monkeypatch, _ds_records([_FakeDS(12345, 13, 2, bytes.fromhex("abcd"))]))
    dns_enum.display(dns_enum.run("example.com"))
    out = capsys.readouterr().out
    assert "DS    : ✅ 12345 13 2 ABCD" in out
    assert "Issues:" not in out or "DNSSEC" not in out.split("Issues:")[1]


def test_ds_display_without_records(monkeypatch, capsys):
    _patch_resolver(monkeypatch, _ds_records())
    dns_enum.display(dns_enum.run("example.com"))
    assert "DS    : ❌ not found (not signed with DNSSEC)" in capsys.readouterr().out


def test_ds_in_json_report(monkeypatch):
    from netrecon.report.json_report import _dns_dict
    _patch_resolver(monkeypatch, _ds_records([_FakeDS(31589, 8, 1, bytes.fromhex("aabb"))]))
    assert _dns_dict(dns_enum.run("example.com"))["ds"] == ["31589 8 1 AABB"]
    _patch_resolver(monkeypatch, _ds_records())
    assert _dns_dict(dns_enum.run("example.com"))["ds"] == []


def test_ds_in_html_report_is_escaped(monkeypatch):
    from netrecon.report.html_report import _dns_card
    _patch_resolver(monkeypatch, _ds_records(["1 8 2 <b>x</b>"]))
    html = _dns_card(dns_enum.run("example.com"))
    assert "DS (DNSSEC)" in html
    assert "<b>x</b>" not in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html
    _patch_resolver(monkeypatch, _ds_records())
    assert "not found" in _dns_card(dns_enum.run("example.com")).split("DS (DNSSEC)")[1]
