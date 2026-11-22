"""
WHOIS lookup — registrar, dates, nameservers, expiry warning.
"""
import re
from datetime import datetime, timezone

import whois

from ..models import WhoisResult
from ..target import normalize_host

_WARN_DAYS = 30
_CRIT_DAYS = 7

_DATE_FORMATS = (
    "%Y-%m-%d",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%d-%b-%Y",
    "%d-%b-%Y %H:%M:%S",
    "%Y.%m.%d",
    "%d.%m.%Y",
    "%d/%m/%Y",
    "%m/%d/%Y",
    "%Y/%m/%d",
    "%a %b %d %H:%M:%S %Y",
    "%a %b %d %H:%M:%S %Z %Y",
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _first(val):
    """Return the first useful element if val is a list, otherwise val itself."""
    if isinstance(val, (list, tuple)):
        for item in val:
            if item not in (None, ""):
                return item
        return None
    return val


def _to_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)



def _parse_english_dated_text(text: str) -> datetime | None:
    """Parse day-Mon-year stamps without depending on the process locale."""
    match = re.search(
        r"(?i)\b(\d{1,2})[-/ ]([A-Za-z]{3})[a-z]*[-/ ](\d{4})(?:\s+(\d{2}:\d{2}:\d{2}))?",
        text,
    )
    if not match:
        return None
    day, mon, year, time_part = match.groups()
    month = _MONTHS.get(mon.lower())
    if not month:
        return None
    hour = minute = second = 0
    if time_part:
        hour, minute, second = (int(part) for part in time_part.split(":"))
    try:
        return _to_aware(datetime(int(year), month, int(day), hour, minute, second))
    except ValueError:
        return None


def parse_whois_date(val) -> datetime | None:
    """Best-effort parse of the mixed types python-whois returns for dates."""
    val = _first(val)
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return _to_aware(val)
    if not isinstance(val, str):
        return None

    text = val.strip()
    if not text:
        return None

    # "2024-01-15T00:00:00.123456Z" or a trailing +00:00
    iso = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        return _to_aware(datetime.fromisoformat(iso))
    except ValueError:
        pass

    english = _parse_english_dated_text(text)
    if english is not None:
        return english

    for fmt in _DATE_FORMATS:
        try:
            return _to_aware(datetime.strptime(text, fmt))
        except ValueError:
            continue
    return None


def _as_text_list(val) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        items = [val]
    elif isinstance(val, (list, tuple, set)):
        items = list(val)
    else:
        items = [val]
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item is None:
            continue
        text = str(item).strip()
        if not text or text.lower() in seen:
            continue
        seen.add(text.lower())
        out.append(text)
    return out


def clean_emails(val) -> list[str]:
    """Drop blanks, None, and values that are not email-like."""
    emails = []
    for item in _as_text_list(val):
        candidate = item.strip().strip("<>").lower()
        if _EMAIL_RE.match(candidate):
            if candidate not in emails:
                emails.append(candidate)
    return emails


def _registrar(val) -> str | None:
    text = _first(val)
    if text is None:
        return None
    name = str(text).strip()
    return name or None


def run(target: str) -> WhoisResult:
    """Perform a WHOIS lookup for *target* and return a WhoisResult."""
    target = normalize_host(target)
    result = WhoisResult()

    try:
        w = whois.whois(target)

        result.registrar = _registrar(getattr(w, "registrar", None))
        result.created = parse_whois_date(getattr(w, "creation_date", None))
        result.expires = parse_whois_date(getattr(w, "expiration_date", None))
        result.updated = parse_whois_date(getattr(w, "updated_date", None))

        raw_ns = getattr(w, "name_servers", None) or []
        result.nameservers = sorted(
            {ns.lower().rstrip(".") for ns in _as_text_list(raw_ns)}
        )

        result.emails = clean_emails(getattr(w, "emails", None))

        if result.expires:
            result.days_until_expiry = (
                result.expires - datetime.now(timezone.utc)
            ).days

            if result.days_until_expiry < 0:
                result.issues.append("Domain registration has EXPIRED")
            elif result.days_until_expiry < _CRIT_DAYS:
                result.issues.append(
                    f"Domain expires in {result.days_until_expiry} days — renew immediately"
                )
            elif result.days_until_expiry < _WARN_DAYS:
                result.issues.append(
                    f"Domain expires in {result.days_until_expiry} days — renew soon"
                )

    except Exception as e:
        result.issues.append(f"WHOIS lookup failed: {e}")

    return result


def display(result: WhoisResult) -> None:
    def _fmt(dt: datetime | None) -> str:
        return dt.strftime("%Y-%m-%d") if dt else "unknown"

    exp_icon = "✅"
    if result.days_until_expiry is not None and result.days_until_expiry < _WARN_DAYS:
        exp_icon = "⚠️ "

    w = 60
    print(f"\n{'─'*w}")
    print(f"  WHOIS")
    print(f"{'─'*w}")
    print(f"  Registrar   : {result.registrar or 'unknown'}")
    print(f"  Created     : {_fmt(result.created)}")
    print(f"  Updated     : {_fmt(result.updated)}")
    print(f"  Expires     : {exp_icon} {_fmt(result.expires)}"
          + (f"  ({result.days_until_expiry}d)" if result.days_until_expiry is not None else ""))
    if result.nameservers:
        print(f"  Nameservers : {result.nameservers[0]}")
        for ns in result.nameservers[1:]:
            print(f"  {'':12}  {ns}")
    if result.emails:
        print(f"  Emails      : {', '.join(result.emails[:3])}")
    if result.issues:
        print(f"\n  ⚠️  Issues:")
        for issue in result.issues:
            print(f"    - {issue}")
    print(f"{'─'*w}\n")
