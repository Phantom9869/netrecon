"""
HTTP security header grader.
Checks for the six headers recommended by securityheaders.com and assigns A+–F.
"""
import re

import requests
from ..models import HeaderResult
from ..target import parse_target

_HSTS_MAX_AGE = re.compile(r"(?:^|;)\s*max-age\s*=\s*\"?(\d+)\"?", re.IGNORECASE)


def _hsts_enabled(value: str) -> bool:
    """True if an HSTS header turns HSTS on.

    RFC 6797: ``max-age=0`` tells the browser to stop treating the host as a
    known HSTS host, so a header that only carries max-age=0 is not protection.
    """
    m = _HSTS_MAX_AGE.search(value)
    return m is not None and int(m.group(1)) > 0


_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}


def _referrer_policy_protects(value: str) -> bool:
    """True if a Referrer-Policy header actually limits the Referer.

    A comma-separated list is a fallback chain, and the browser uses the last
    token it recognises. ``unsafe-url`` sends the full URL, path and query
    included, to every destination, even on an HTTPS to HTTP downgrade, so it
    gives no protection. A header with no recognised token is ignored by the
    browser and leaves the default policy in place.
    """
    effective = None
    for token in value.split(","):
        token = token.strip().lower()
        if token in _REFERRER_POLICIES:
            effective = token
    return effective not in (None, "unsafe-url")


# Each entry: header name → {description, weight, validator}
SECURITY_HEADERS: dict[str, dict] = {
    "Strict-Transport-Security": {
        "desc":   "HSTS — forces HTTPS connections",
        "weight": 2,
        "check":  _hsts_enabled,
        "hint":   "e.g. max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "desc":   "CSP — prevents XSS and injection attacks",
        "weight": 2,
        "check":  lambda v: len(v) > 0,
        "hint":   "e.g. default-src 'self'",
    },
    "X-Frame-Options": {
        "desc":   "Clickjacking protection",
        "weight": 1,
        "check":  lambda v: v.upper() in ("DENY", "SAMEORIGIN"),
        "hint":   "DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "desc":   "Prevents MIME-type sniffing",
        "weight": 1,
        "check":  lambda v: v.lower() == "nosniff",
        "hint":   "nosniff",
    },
    "Referrer-Policy": {
        "desc":   "Controls referrer information leakage",
        "weight": 1,
        "check":  _referrer_policy_protects,
        "hint":   "e.g. strict-origin-when-cross-origin (not unsafe-url)",
    },
    "Permissions-Policy": {
        "desc":   "Restricts browser feature access",
        "weight": 1,
        "check":  lambda v: len(v) > 0,
        "hint":   "e.g. geolocation=(), camera=()",
    },
}

_MAX_SCORE = sum(m["weight"] for m in SECURITY_HEADERS.values())


def _grade(score: int, max_score: int) -> str:
    ratio = score / max_score if max_score else 0
    if ratio >= 0.96: return "A+"
    if ratio >= 0.80: return "A"
    if ratio >= 0.65: return "B"
    if ratio >= 0.50: return "C"
    if ratio >= 0.35: return "D"
    return "F"


def run(target: str, timeout: int = 10) -> HeaderResult:
    """Fetch *target* over HTTPS and grade its security headers."""
    result = HeaderResult(max_score=_MAX_SCORE)
    try:
        url = parse_target(target).http_url()
    except ValueError as exc:
        result.details["error"] = str(exc)
        result.missing = list(SECURITY_HEADERS.keys())
        return result

    try:
        resp  = requests.get(
            url, timeout=timeout, allow_redirects=True,
            headers={"User-Agent": "netrecon/1.0"},
        )
        hdrs  = resp.headers
        score = 0

        for header, meta in SECURITY_HEADERS.items():
            val = hdrs.get(header, "")
            if val and meta["check"](val):
                score += meta["weight"]
                result.present.append(header)
                result.details[header] = val
            else:
                result.missing.append(header)

        result.score = score
        result.grade = _grade(score, _MAX_SCORE)

        # Also record server/tech disclosure
        server = hdrs.get("Server", "")
        x_pow  = hdrs.get("X-Powered-By", "")
        if server:
            result.details["Server"] = server
        if x_pow:
            result.details["X-Powered-By"] = x_pow

    except requests.exceptions.SSLError:
        result.missing = list(SECURITY_HEADERS.keys())
        result.details["error"] = "SSL handshake failed — try http:// prefix"
    except requests.RequestException as e:
        result.missing = list(SECURITY_HEADERS.keys())
        result.details["error"] = str(e)

    return result


def display(result: HeaderResult) -> None:
    w = 60
    grade_icons = {"A": "✅", "B": "🟡", "C": "🟠", "D": "🔴", "F": "❌"}
    icon = grade_icons.get(result.grade[0], "❓")

    print(f"\n{'─'*w}")
    print(f"  HTTP SECURITY HEADERS  {icon} Grade {result.grade}  "
          f"({result.score}/{result.max_score} pts)")
    print(f"{'─'*w}")

    print("\n  ✅ Present:")
    if result.present:
        for h in result.present:
            val = result.details.get(h, "")
            short = val[:55] + "…" if len(val) > 55 else val
            print(f"    {h:<35} {short}")
    else:
        print("    (none)")

    print("\n  ❌ Missing:")
    if result.missing:
        for h in result.missing:
            meta = SECURITY_HEADERS.get(h, {})
            print(f"    {h:<35} ← {meta.get('hint', '')}")
    else:
        print("    (none — perfect!)")

    # Server disclosure warnings
    for key in ("Server", "X-Powered-By"):
        if key in result.details:
            print(f"\n  ⚠️  Tech disclosure via '{key}': {result.details[key]}")

    print(f"{'─'*w}\n")
