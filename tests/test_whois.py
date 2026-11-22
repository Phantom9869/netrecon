"""Tests for whois_lookup date, email, and expiry handling."""
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from netrecon.modules import whois_lookup
from netrecon.models import WhoisResult


def test_parse_datetime_objects_are_made_utc():
    naive = datetime(2026, 1, 15, 12, 0, 0)
    parsed = whois_lookup.parse_whois_date(naive)
    assert parsed == datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


def test_parse_string_dates():
    assert whois_lookup.parse_whois_date("2026-04-01") == datetime(2026, 4, 1, tzinfo=timezone.utc)
    assert whois_lookup.parse_whois_date("01-Apr-2026") == datetime(2026, 4, 1, tzinfo=timezone.utc)
    assert whois_lookup.parse_whois_date("2026-04-01T00:00:00Z") == datetime(2026, 4, 1, tzinfo=timezone.utc)


def test_parse_uses_the_first_usable_list_entry():
    parsed = whois_lookup.parse_whois_date([None, "", "2025-12-31 23:59:59"])
    assert parsed == datetime(2025, 12, 31, 23, 59, 59, tzinfo=timezone.utc)


def test_parse_unrecognised_or_empty_is_none():
    assert whois_lookup.parse_whois_date(None) is None
    assert whois_lookup.parse_whois_date("") is None
    assert whois_lookup.parse_whois_date(["", None]) is None
    assert whois_lookup.parse_whois_date("not a date") is None


def test_clean_emails_drops_junk_and_deduplicates():
    cleaned = whois_lookup.clean_emails(
        [None, "", "Admin@Example.COM", "admin@example.com", "not-an-email", 123, "hostmaster@example.net"]
    )
    assert cleaned == ["admin@example.com", "hostmaster@example.net"]


def test_string_dates_do_not_abort_the_lookup():
    record = SimpleNamespace(
        registrar=["Example Registrar"],
        creation_date="2020-01-01",
        expiration_date="2099-12-31T00:00:00Z",
        updated_date=["", "2024-06-15"],
        name_servers=["NS1.EXAMPLE.COM.", "ns1.example.com", None],
        emails=["abuse@example.com", None, "nope"],
    )
    with patch.object(whois_lookup.whois, "whois", return_value=record):
        result = whois_lookup.run("example.com")
    assert result.registrar == "Example Registrar"
    assert result.created == datetime(2020, 1, 1, tzinfo=timezone.utc)
    assert result.expires == datetime(2099, 12, 31, tzinfo=timezone.utc)
    assert result.updated == datetime(2024, 6, 15, tzinfo=timezone.utc)
    assert result.nameservers == ["ns1.example.com"]
    assert result.emails == ["abuse@example.com"]
    assert result.days_until_expiry is not None and result.days_until_expiry > 30
    assert result.issues == []


def test_expiry_warnings_and_expired_domain():
    expired = SimpleNamespace(
        registrar="Example",
        creation_date=None,
        expiration_date=datetime.now(timezone.utc) - timedelta(days=3),
        updated_date=None,
        name_servers=[],
        emails=[],
    )
    with patch.object(whois_lookup.whois, "whois", return_value=expired):
        result = whois_lookup.run("expired.example")
    assert result.days_until_expiry is not None and result.days_until_expiry < 0
    assert any("EXPIRED" in issue for issue in result.issues)

    soon = SimpleNamespace(
        registrar="Example",
        creation_date=None,
        expiration_date=datetime.now(timezone.utc) + timedelta(days=10),
        updated_date=None,
        name_servers=[],
        emails=[],
    )
    with patch.object(whois_lookup.whois, "whois", return_value=soon):
        result = whois_lookup.run("soon.example")
    assert any("renew soon" in issue for issue in result.issues)


def test_lookup_failure_is_recorded_instead_of_raised():
    with patch.object(whois_lookup.whois, "whois", side_effect=RuntimeError("rate limited")):
        result = whois_lookup.run("example.com")
    assert isinstance(result, WhoisResult)
    assert result.expires is None
    assert any("WHOIS lookup failed: rate limited" in issue for issue in result.issues)


def test_html_report_timestamp_is_utc(tmp_path, capsys):
    from netrecon.models import ReconReport
    from netrecon.report import html_report

    report = ReconReport(target="example.com")
    assert report.scanned_at.tzinfo is not None
    path = tmp_path / "report.html"
    html_report.save(report, path)
    text = path.read_text()
    stamp = report.scanned_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    assert stamp in text
