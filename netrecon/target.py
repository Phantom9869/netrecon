"""Normalize and validate recon targets (hostnames, IPs, and URL-style input)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALLOWED_SCHEMES = {"http", "https"}


@dataclass(frozen=True)
class Target:
    host: str
    port: int | None = None
    scheme: str | None = None

    def http_url(self, default_scheme: str = "https") -> str:
        """Build an origin URL for HTTP modules."""
        scheme = self.scheme or default_scheme
        host = format_host(self.host)
        if self.port and not _is_default_port(scheme, self.port):
            return f"{scheme}://{host}:{self.port}"
        return f"{scheme}://{host}"


def format_host(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _is_default_port(scheme: str, port: int) -> bool:
    return (scheme == "https" and port == 443) or (scheme == "http" and port == 80)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def canonical_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or len(host) > 253:
        raise ValueError("invalid target host")
    if _is_ip(host):
        return host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid target host") from exc
    labels = host.split(".")
    if not labels or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("invalid target host")
    return host


def parse_target(raw: str) -> Target:
    """Return a hostname or IP, stripping schemes, paths, userinfo, and ports.

    ``https://Example.COM:8443/path`` → host ``example.com``, port 8443, scheme https.
    ``http.example.com`` stays a hostname (it is not treated as an HTTP URL).
    Credentials, non-http(s) schemes, and control characters are rejected.
    """
    if raw is None:
        raise ValueError("invalid target")
    text = raw.strip()
    if not text or len(text) > 2048:
        raise ValueError("invalid target")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError("invalid target")
    if "\\" in text or text.startswith("//") or text.startswith("/"):
        raise ValueError("invalid target")

    scheme = None
    port = None
    host = text

    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme not in _ALLOWED_SCHEMES:
            raise ValueError("only http and https targets are supported")
        if parts.username or parts.password:
            raise ValueError("credentials in the target URL are not allowed")
        if not parts.hostname:
            raise ValueError("invalid target host")
        try:
            port = parts.port
        except ValueError as exc:
            raise ValueError("invalid target port") from exc
        scheme = parts.scheme
        host = parts.hostname
    else:
        # Bare IPv6, or host:port / IPv4:port.
        if text.startswith("[") and "]" in text:
            close = text.index("]")
            host = text[1:close]
            rest = text[close + 1 :]
            if rest.startswith(":"):
                port = _parse_port(rest[1:])
            elif rest.startswith("/") or rest == "":
                pass
            else:
                raise ValueError("invalid target")
        elif _is_ip(text):
            host = text
        elif text.count(":") == 1:
            host, port_text = text.rsplit(":", 1)
            if "/" in port_text:
                port_text, _path = port_text.split("/", 1)
            port = _parse_port(port_text)
        elif "/" in text:
            host = text.split("/", 1)[0]
        else:
            host = text

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("invalid target port")

    return Target(host=canonical_host(host), port=port, scheme=scheme)


def normalize_host(raw: str) -> str:
    """Return the canonical hostname or IP for *raw*."""
    return parse_target(raw).host


def _parse_port(value: str) -> int:
    if not value.isdigit():
        raise ValueError("invalid target port")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("invalid target port")
    return port
