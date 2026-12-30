"""Tests for ssl_check module."""
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

import pytest

from netrecon.models import ReconReport, SslResult
from netrecon.modules import ssl_check
from netrecon.report import html_report


def _cert_dict(cn="example.com", issuer="Let's Encrypt", days_left=90, sans=None):
    expiry = datetime.now(timezone.utc) + timedelta(days=days_left)
    stamp = expiry.strftime("%b %d %H:%M:%S %Y GMT")
    return {
        "subject": ((("commonName", cn),),),
        "issuer": ((("organizationName", issuer),),),
        "notAfter": stamp,
        "subjectAltName": tuple(("DNS", name) for name in (sans or [cn])),
    }


def _fake_ssock(cert, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384"):
    ssock = MagicMock()
    ssock.getpeercert.return_value = cert
    ssock.version.return_value = version
    ssock.cipher.return_value = (cipher, "TLSv1.3", 256)
    ssock.__enter__.return_value = ssock
    ssock.__exit__.return_value = False
    return ssock


def _run_with_socket(ssock, *, verify_error=None):
    with patch.object(ssl_check, "_handshake") as mocked:
        if verify_error is not None:
            mocked.side_effect = [verify_error, ssock]
        else:
            mocked.return_value = ssock
        return ssl_check.run("example.com", port=443)


def test_healthy_cert_has_no_issues():
    result = _run_with_socket(_fake_ssock(_cert_dict(days_left=90)))
    assert result.valid is True
    assert result.subject == "example.com"
    assert result.issuer == "Let's Encrypt"
    assert result.days_left is not None and result.days_left >= 89
    assert result.san == ["example.com"]
    assert result.issues == []


def test_expired_cert_is_inspected_after_verification_fails():
    import ssl

    cert = _cert_dict(days_left=-5, sans=["example.com", "www.example.com"])
    err = ssl.SSLCertVerificationError("certificate has expired")
    result = _run_with_socket(_fake_ssock(cert, version="TLSv1.2"), verify_error=err)
    assert result.valid is False
    assert result.subject == "example.com"
    assert result.san == ["example.com", "www.example.com"]
    assert any("EXPIRED" in issue for issue in result.issues)
    assert any("Certificate verification failed" in issue for issue in result.issues)


def test_cert_expiring_soon_is_a_warning():
    result = SslResult(valid=True, days_left=20, san=["example.com"], tls_version="TLSv1.3")
    ssl_check.add_quality_issues(result)
    assert any("renew soon" in issue for issue in result.issues)
    assert all("EXPIRED" not in issue for issue in result.issues)


def test_cert_expiring_critically():
    result = SslResult(valid=True, days_left=5, san=["example.com"], tls_version="TLSv1.3")
    ssl_check.add_quality_issues(result)
    assert any("renew immediately" in issue for issue in result.issues)


def test_missing_expiry_is_not_treated_as_already_expired():
    result = SslResult(valid=True, days_left=None, expiry=None, san=["example.com"], tls_version="TLSv1.3")
    ssl_check.add_quality_issues(result)
    assert result.issues == []


def test_weak_tls_versions_are_flagged():
    for weak in ("TLSv1", "TLSv1.1", "SSLv3"):
        result = SslResult(valid=True, days_left=90, san=["example.com"], tls_version=weak)
        ssl_check.add_quality_issues(result)
        assert any("Weak protocol" in issue for issue in result.issues), weak


def test_tls_12_and_13_are_not_flagged():
    for version in ("TLSv1.2", "TLSv1.3"):
        result = SslResult(valid=True, days_left=90, san=["example.com"], tls_version=version)
        ssl_check.add_quality_issues(result)
        assert result.issues == []


def test_missing_sans_add_an_issue():
    result = SslResult(valid=True, days_left=90, san=[], tls_version="TLSv1.3")
    ssl_check.add_quality_issues(result)
    assert any("Subject Alternative Names" in issue for issue in result.issues)


def test_parse_space_padded_openssl_timestamp():
    parsed = ssl_check._parse_cert_time("Dec  1 00:00:00 2027 GMT")
    assert parsed == datetime(2027, 12, 1, 0, 0, 0, tzinfo=timezone.utc)


def test_parse_cert_time_rejects_garbage():
    assert ssl_check._parse_cert_time("") is None
    assert ssl_check._parse_cert_time("not-a-date") is None


def _openssl_der(tmp_path):
    import shutil
    import subprocess

    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    der_path = tmp_path / "cert.der"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=expired.example",
            "-addext", "subjectAltName=DNS:expired.example",
        ],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-outform", "DER", "-out", str(der_path)],
        check=True, capture_output=True,
    )
    return der_path.read_bytes()


def test_unverified_der_certificate_is_decoded(tmp_path):
    import ssl as stdlib_ssl

    der = _openssl_der(tmp_path)
    decoded = ssl_check._decode_der_cert(der)
    assert decoded
    mapped = dict(x[0] for x in decoded.get("subject", []))
    assert mapped.get("commonName") == "expired.example"
    sans = [val for kind, val in decoded.get("subjectAltName", []) if kind == "DNS"]
    assert "expired.example" in sans

    ssock = MagicMock()
    ssock.getpeercert.side_effect = lambda binary_form=False: der if binary_form else {}
    ssock.version.return_value = "TLSv1.2"
    ssock.cipher.return_value = ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128)
    ssock.__enter__.return_value = ssock
    ssock.__exit__.return_value = False

    err = stdlib_ssl.SSLCertVerificationError("self signed certificate")
    result = _run_with_socket(ssock, verify_error=err)
    assert result.valid is False
    assert result.subject == "expired.example"
    assert "expired.example" in result.san
    assert any("Certificate verification failed" in issue for issue in result.issues)


def test_connection_error_returns_a_result_without_hanging():
    with patch.object(ssl_check.socket, "create_connection", side_effect=OSError("refused")):
        result = ssl_check.run("192.0.2.1", port=443)
    assert result.valid is False
    assert result.days_left is None
    assert any("Connection failed" in issue for issue in result.issues)
    assert all("expires in 0 days" not in issue for issue in result.issues)


def test_invalid_port_does_not_connect():
    with patch.object(ssl_check.socket, "create_connection") as connect:
        result = ssl_check.run("example.com", port=0)
    connect.assert_not_called()
    assert result.valid is False
    assert any("Invalid port" in issue for issue in result.issues)


def test_html_report_handles_unknown_expiry(tmp_path):
    report = ReconReport(target="example.com")
    report.ssl = SslResult(valid=False, subject="example.com", days_left=None, issues=["verification failed"])
    path = tmp_path / "report.html"
    html_report.save(report, path)
    text = path.read_text()
    assert "example.com" in text
    assert "verification failed" in text


def test_summary_does_not_crash_when_expiry_is_unknown(capsys):
    report = ReconReport(target="example.com")
    report.ssl = SslResult(valid=False, tls_version="TLSv1.2", days_left=None, issuer="Unknown")
    report.summary()
    out = capsys.readouterr().out
    assert "unknown expiry" in out


WEAK_CIPHERS = [
    "ECDHE-RSA-RC4-SHA",
    "TLS_RSA_WITH_RC4_128_SHA",
    "DES-CBC3-SHA",
    "EDH-RSA-DES-CBC-SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "NULL-SHA",
    "ECDHE-RSA-NULL-SHA",
    "EXP-RC4-MD5",
    "EXP-DES-CBC-SHA",
    "ADH-AES256-SHA",
]


def _cipher_issues(result):
    return [issue for issue in result.issues if "Weak cipher" in issue]


def test_weak_ciphers_are_flagged_by_name():
    for cipher in WEAK_CIPHERS[:8]:
        assert ssl_check.weak_cipher_reason(cipher) is not None, cipher
    assert ssl_check.weak_cipher_reason("ADH-AES256-GCM-SHA384") == "no server authentication"


def test_rc4_cipher_adds_an_issue_to_the_result():
    result = _run_with_socket(_fake_ssock(_cert_dict(), cipher="ECDHE-RSA-RC4-SHA"))
    issues = _cipher_issues(result)
    assert len(issues) == 1
    assert "ECDHE-RSA-RC4-SHA" in issues[0]
    assert "RC4" in issues[0]


def test_3des_cipher_adds_an_issue_to_the_result():
    result = _run_with_socket(
        _fake_ssock(_cert_dict(), version="TLSv1.2", cipher="ECDHE-RSA-DES-CBC3-SHA")
    )
    assert len(_cipher_issues(result)) == 1


def test_modern_ciphers_are_not_flagged():
    for cipher in (
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "TLS_AES_128_GCM_SHA256",
    ):
        assert ssl_check.weak_cipher_reason(cipher) is None, cipher
        result = _run_with_socket(_fake_ssock(_cert_dict(), cipher=cipher))
        assert _cipher_issues(result) == []


def test_missing_cipher_name_is_not_flagged():
    assert ssl_check.weak_cipher_reason("") is None


def test_anonymous_aecdh_cipher_is_flagged():
    assert ssl_check.weak_cipher_reason("AECDH-AES128-SHA") == "no server authentication"


def test_weak_cipher_is_flagged_even_when_verification_fails():
    import ssl

    err = ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")
    result = _run_with_socket(
        _fake_ssock(_cert_dict(), cipher="RC4-SHA"), verify_error=err
    )
    assert len(_cipher_issues(result)) == 1


def _cert_with_lifetime(lifetime_days, days_left=90):
    cert = _cert_dict(days_left=days_left)
    expiry = datetime.now(timezone.utc) + timedelta(days=days_left)
    start = expiry - timedelta(days=lifetime_days)
    cert["notBefore"] = start.strftime("%b %d %H:%M:%S %Y GMT")
    return cert


def _lifetime_issues(result):
    return [i for i in result.issues if "browsers reject publicly" in i]


def test_certificate_valid_for_more_than_398_days_is_flagged():
    result = _run_with_socket(_fake_ssock(_cert_with_lifetime(825)))
    assert result.validity_days == 825
    found = _lifetime_issues(result)
    assert len(found) == 1
    assert "825 days" in found[0]


def test_certificate_valid_for_398_days_is_not_flagged():
    result = _run_with_socket(_fake_ssock(_cert_with_lifetime(398)))
    assert result.validity_days == 398
    assert _lifetime_issues(result) == []


def test_certificate_valid_for_399_days_is_flagged():
    result = _run_with_socket(_fake_ssock(_cert_with_lifetime(399)))
    assert len(_lifetime_issues(result)) == 1


def test_short_lived_certificate_is_not_flagged():
    result = _run_with_socket(_fake_ssock(_cert_with_lifetime(90, days_left=60)))
    assert result.validity_days == 90
    assert _lifetime_issues(result) == []


def test_missing_not_before_leaves_lifetime_unknown():
    result = _run_with_socket(_fake_ssock(_cert_dict(days_left=90)))
    assert result.validity_days is None
    assert _lifetime_issues(result) == []


def test_unparseable_not_before_leaves_lifetime_unknown():
    cert = _cert_dict(days_left=90)
    cert["notBefore"] = "not a date"
    result = _run_with_socket(_fake_ssock(cert))
    assert result.validity_days is None
    assert _lifetime_issues(result) == []


def test_long_lifetime_is_flagged_even_when_verification_fails():
    import ssl as stdlib_ssl

    err = stdlib_ssl.SSLCertVerificationError("self signed certificate")
    result = _run_with_socket(
        _fake_ssock(_cert_with_lifetime(3650)), verify_error=err
    )
    assert result.valid is False
    assert len(_lifetime_issues(result)) == 1


def test_json_report_includes_validity_days():
    import json

    from netrecon.report.json_report import _ssl_dict

    result = _run_with_socket(_fake_ssock(_cert_with_lifetime(825)))
    data = json.loads(json.dumps(_ssl_dict(result)))
    assert data["validity_days"] == 825
