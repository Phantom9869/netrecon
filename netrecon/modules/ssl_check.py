"""
SSL/TLS inspection — certificate validity, expiry, TLS version, cipher, SANs.
Uses only stdlib ssl + socket (no extra dependencies).
"""
import os
import ssl
import socket
import tempfile
from datetime import datetime, timezone
from ..models import SslResult
from ..target import parse_target

_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}
_EXPIRY_WARN_DAYS = 30
_EXPIRY_CRIT_DAYS = 14
# CA/Browser Forum limit for publicly trusted TLS certificates since 2020-09-01.
_MAX_PUBLIC_VALIDITY_DAYS = 398
_CONNECT_TIMEOUT = 10


def _parse_cert_time(value: str) -> datetime | None:
    """Parse an OpenSSL notAfter/notBefore stamp as UTC."""
    if not value:
        return None
    text = value.strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _decode_der_cert(der: bytes) -> dict:
    """Build the stdlib getpeercert()-style dict from a raw DER certificate."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if not der or decode is None:
        return {}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(ssl.DER_cert_to_PEM_cert(der))
        return decode(path) or {}
    except Exception:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _peer_cert(ssock: ssl.SSLSocket) -> dict:
    """Return certificate fields even when the handshake did not verify the cert.

    ``SSLSocket.getpeercert()`` is empty when ``verify_mode`` is ``CERT_NONE``,
    so a recon tool that wants to inspect expired or mismatched certificates
    has to decode the DER form itself.
    """
    cert = ssock.getpeercert()
    if cert:
        return cert
    der = ssock.getpeercert(binary_form=True)
    return _decode_der_cert(der) if der else {}


def _fill_from_socket(result: SslResult, ssock: ssl.SSLSocket) -> None:
    cert = _peer_cert(ssock)
    result.tls_version = ssock.version() or ""
    cipher_info = ssock.cipher()
    result.cipher = cipher_info[0] if cipher_info else ""

    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    result.subject = subject.get("commonName", "")
    result.issuer = issuer.get("organizationName", "")

    expiry = _parse_cert_time(cert.get("notAfter", "") or "")
    if expiry is not None:
        result.expiry = expiry
        result.days_left = (expiry - datetime.now(timezone.utc)).days

    result.san = [
        val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"
    ]

    not_before = _parse_cert_time(cert.get("notBefore", "") or "")
    if not_before is not None and result.expiry is not None:
        result.validity_days = (result.expiry - not_before).days


# Substrings of cipher-suite names that mark a broken or obsolete cipher.
# Matched case-insensitively against both the OpenSSL name (ECDHE-RSA-RC4-SHA)
# and the IANA name (TLS_RSA_WITH_RC4_128_SHA).
_WEAK_CIPHER_MARKERS = (
    ("NULL", "no encryption"),
    ("EXPORT", "export-grade encryption"),
    ("anon", "no server authentication"),
    ("RC4", "RC4 is broken"),
    ("DES", "DES and 3DES are obsolete"),
    ("MD5", "MD5 integrity check"),
)


def weak_cipher_reason(cipher: str) -> str | None:
    """Return why *cipher* is weak, or None if it is not a known weak suite."""
    if not cipher:
        return None
    upper = cipher.upper()
    # OpenSSL names anonymous suites ADH-... or AECDH-..., without "anon".
    if upper.startswith(("ADH-", "AECDH-")):
        return "no server authentication"
    for marker, reason in _WEAK_CIPHER_MARKERS:
        if marker.upper() in upper:
            return reason
    return None


def add_quality_issues(result: SslResult) -> None:
    """Flag weak protocols, weak ciphers, expiry problems, and missing SANs."""
    reason = weak_cipher_reason(result.cipher)
    if reason is not None:
        result.issues.append(
            f"Weak cipher suite negotiated: {result.cipher} ({reason})"
        )
    if result.tls_version in _WEAK_PROTOCOLS:
        result.issues.append(
            f"Weak protocol in use: {result.tls_version} — upgrade to TLS 1.2+"
        )
    if result.days_left is not None:
        if result.days_left < 0:
            result.issues.append("Certificate is EXPIRED")
        elif result.days_left < _EXPIRY_CRIT_DAYS:
            result.issues.append(
                f"Certificate expires in {result.days_left} days — renew immediately"
            )
        elif result.days_left < _EXPIRY_WARN_DAYS:
            result.issues.append(
                f"Certificate expires in {result.days_left} days — renew soon"
            )
    if not result.san:
        result.issues.append(
            "No Subject Alternative Names (SANs) — may cause browser errors"
        )
    lifetime = result.validity_days
    if lifetime is not None and lifetime > _MAX_PUBLIC_VALIDITY_DAYS:
        result.issues.append(
            f"Certificate is valid for {lifetime} days — browsers reject publicly "
            f"trusted certificates valid for more than {_MAX_PUBLIC_VALIDITY_DAYS} days"
        )


def _handshake(target: str, port: int, *, verify: bool) -> ssl.SSLSocket:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((target, port), timeout=_CONNECT_TIMEOUT)
    try:
        return ctx.wrap_socket(sock, server_hostname=target)
    except Exception:
        sock.close()
        raise


def run(target: str, port: int = 443) -> SslResult:
    """Connect to *target*:*port*, pull the TLS certificate, and analyse it.

    Verification failures (expired, self-signed, or hostname mismatch) are
    still inspected so the report includes subject, expiry, SANs, and protocol.
    """
    result = SslResult()
    try:
        parsed = parse_target(target)
    except ValueError as exc:
        result.issues.append(str(exc))
        return result
    host = parsed.host
    if parsed.port is not None:
        port = parsed.port
    if not isinstance(port, int) or not 1 <= port <= 65535:
        result.issues.append(f"Invalid port: {port}")
        return result

    try:
        try:
            with _handshake(host, port, verify=True) as ssock:
                _fill_from_socket(result, ssock)
            result.valid = True
        except ssl.SSLCertVerificationError as exc:
            try:
                with _handshake(host, port, verify=False) as ssock:
                    _fill_from_socket(result, ssock)
            except (ssl.SSLError, OSError):
                result.valid = False
                result.issues.append(f"Certificate verification failed: {exc}")
                return result
            result.valid = False
            result.issues.append(f"Certificate verification failed: {exc}")
        add_quality_issues(result)
    except ssl.SSLError as exc:
        result.valid = False
        result.issues.append(f"SSL error: {exc}")
    except (OSError, ConnectionRefusedError) as exc:
        result.valid = False
        result.issues.append(f"Connection failed: {exc}")

    return result


def display(result: SslResult) -> None:
    w = 60
    fresh = result.valid and result.days_left is not None and result.days_left > _EXPIRY_WARN_DAYS
    icon = "✅" if fresh else "⚠️ "
    if result.days_left is None:
        expiry_line = f"{result.expiry or 'unknown'}"
    else:
        expiry_line = f"{result.expiry}  ({result.days_left} days)"
    print(f"\n{'─'*w}")
    print(f"  SSL / TLS CHECK  {icon}")
    print(f"{'─'*w}")
    print(f"  Valid      : {result.valid}")
    print(f"  Subject    : {result.subject}")
    print(f"  Issuer     : {result.issuer}")
    print(f"  Expires    : {expiry_line}")
    print(f"  Protocol   : {result.tls_version}")
    print(f"  Cipher     : {result.cipher}")
    if result.san:
        print(f"  SANs       : {', '.join(result.san[:6])}"
              + (f"  (+{len(result.san)-6} more)" if len(result.san) > 6 else ""))
    if result.issues:
        print(f"\n  ⚠️  Issues:")
        for issue in result.issues:
            print(f"    - {issue}")
    print(f"{'─'*w}\n")
