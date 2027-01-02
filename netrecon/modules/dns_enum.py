"""
DNS enumeration — A, AAAA, MX, NS, TXT, SOA, SPF, DMARC, CAA, DS.
Flags common misconfigurations.
"""
import shlex

import dns.resolver
from ..models import DnsResult
from ..target import normalize_host

_TIMEOUT  = 5
_LIFETIME = 10


def _make_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.timeout  = _TIMEOUT
    r.lifetime = _LIFETIME
    return r


def _query(resolver: dns.resolver.Resolver, target: str, qtype: str):
    try:
        return resolver.resolve(target, qtype)
    except Exception:
        return []


def txt_text(record) -> str:
    """Join a TXT record's character strings into one value (RFC 7208)."""
    parts = getattr(record, "strings", None)
    if parts:
        chunks = []
        for item in parts:
            if isinstance(item, bytes):
                chunks.append(item.decode("utf-8", "replace"))
            else:
                chunks.append(str(item))
        return "".join(chunks)
    text = record.to_text().strip()
    # to_text() quotes each chunk: "v=spf1 " "include:example.net"
    if text.startswith('"') and '"' in text[1:]:
        try:
            return "".join(shlex.split(text))
        except ValueError:
            return text.strip('"')
    return text.strip('"')


def spf_all_qualifier(spf: str) -> str | None:
    """Return the qualifier of the SPF ``all`` mechanism, or None if absent.

    ``+all`` (or a bare ``all``, which defaults to pass) lets any server send
    mail for the domain. ``?all`` is neutral and gives receivers no guidance.
    """
    for term in spf.lower().split()[1:]:
        name = term[1:] if term[:1] in "+-~?" else term
        if name == "all":
            return term[0] if term[:1] in "+-~?" else "+"
    return None


def dmarc_policy(dmarc: str) -> str | None:
    """Return the DMARC ``p=`` policy (none, quarantine, reject), lowercased."""
    for part in dmarc.split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip().lower() == "p":
            return value.strip().lower()
    return None


def _mx_exchange(entry: str) -> str:
    """Return the exchange host from a stored ``"<preference> <exchange>"`` MX entry."""
    parts = entry.split(None, 1)
    return parts[1].strip() if len(parts) == 2 else ""


def is_null_mx(mx: list[str]) -> bool:
    """True if *mx* is a single RFC 7505 null MX record (``0 .``).

    A null MX tells senders that the domain accepts no mail at all, so it is
    a deliberate choice rather than a missing record.
    """
    return len(mx) == 1 and _mx_exchange(mx[0]) == "."


def has_null_mx_conflict(mx: list[str]) -> bool:
    """True if a null MX is published alongside other MX records (RFC 7505 violation)."""
    nulls = [entry for entry in mx if _mx_exchange(entry) == "."]
    return bool(nulls) and len(mx) > 1


def format_caa(record) -> str:
    """Render a CAA record as flags tag "value" (RFC 8659)."""
    flags = getattr(record, "flags", None)
    tag = getattr(record, "tag", None)
    value = getattr(record, "value", None)
    if flags is None or tag is None or value is None:
        return str(record)
    if isinstance(tag, bytes):
        tag = tag.decode("ascii", "replace")
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return f'{flags} {tag} "{value}"'


def format_ds(record) -> str:
    """Render a DS record as key tag, algorithm, digest type and digest (RFC 4034)."""
    tag = getattr(record, "key_tag", None)
    if tag is None:
        return str(record)
    digest = getattr(record, "digest", b"")
    if isinstance(digest, (bytes, bytearray)):
        digest = digest.hex().upper()
    return f"{tag} {record.algorithm} {record.digest_type} {digest}"


def caa_lookup(resolver, target: str) -> tuple:
    """Find the CAA records that apply to *target*.

    RFC 8659: when a name has no CAA records, the records of its parent
    domain apply. Walk up the labels, stopping at the top-level domain,
    and return the name the records came from plus the formatted records.
    """
    labels = target.rstrip(".").split(".")
    for start in range(max(len(labels) - 1, 1)):
        name = ".".join(labels[start:])
        answers = list(_query(resolver, name, "CAA"))
        if answers:
            return name, [format_caa(r) for r in answers]
    return None, []


def run(target: str) -> DnsResult:
    """Enumerate DNS records for *target* and return a DnsResult."""
    target = normalize_host(target)
    result   = DnsResult()
    resolver = _make_resolver()

    # A / AAAA
    for r in _query(resolver, target, "A"):
        result.a.append(str(r))
    for r in _query(resolver, target, "AAAA"):
        result.aaaa.append(str(r))

    # MX
    for r in _query(resolver, target, "MX"):
        result.mx.append(f"{r.preference} {r.exchange}")

    # NS
    for r in _query(resolver, target, "NS"):
        result.ns.append(str(r).rstrip("."))

    # TXT — join split character-strings and extract SPF
    spf_records = []
    for r in _query(resolver, target, "TXT"):
        text = txt_text(r)
        result.txt.append(text)
        if text.lower().startswith("v=spf1"):
            spf_records.append(text)
    if spf_records:
        result.spf = spf_records[0]

    # SOA
    soa_ans = _query(resolver, target, "SOA")
    if soa_ans:
        result.soa = str(soa_ans[0])

    # DMARC — lives at _dmarc.<target>
    for r in _query(resolver, f"_dmarc.{target}", "TXT"):
        text = txt_text(r)
        if text.lower().startswith("v=dmarc1"):
            result.dmarc = text
            break

    # CAA — may be inherited from a parent domain
    result.caa_host = target.rstrip(".").lower()
    result.caa_source, result.caa = caa_lookup(resolver, target)

    # DS — a DS record in the parent zone means the domain is signed with DNSSEC
    result.ds = [format_ds(r) for r in _query(resolver, target, "DS")]

    # ── Issues ────────────────────────────────────────────────────────
    if not result.a:
        result.issues.append("No A records — domain may not resolve")
    if not result.aaaa:
        result.issues.append("No IPv6 (AAAA) records")
    if not result.ns:
        result.issues.append("No NS records found")
    elif len(result.ns) < 2:
        result.issues.append("Only 1 nameserver — single point of failure")
    if not result.spf:
        result.issues.append("No SPF record — domain open to email spoofing")
    elif len(spf_records) > 1:
        result.issues.append("Multiple SPF records published — only one is valid")
    else:
        qualifier = spf_all_qualifier(result.spf)
        if qualifier == "+":
            result.issues.append("SPF ends in +all — any server is allowed to send mail for this domain")
        elif qualifier == "?":
            result.issues.append("SPF ends in ?all — neutral, receivers treat it like no SPF")
        elif qualifier is None and "redirect=" not in result.spf.lower():
            result.issues.append("SPF has no 'all' mechanism — unmatched senders get a neutral result")
    if not result.dmarc:
        result.issues.append("No DMARC record — no email authentication policy")
    elif dmarc_policy(result.dmarc) == "none":
        result.issues.append("DMARC policy is p=none — failures are only reported, not quarantined or rejected")
    if not result.mx:
        result.issues.append("No MX records — domain cannot receive email")
    elif has_null_mx_conflict(result.mx):
        result.issues.append(
            "Null MX published alongside other MX records — RFC 7505 allows only the null MX"
        )
    if not result.caa:
        result.issues.append(
            "No CAA records — any certificate authority may issue certificates for this domain"
        )
    if not result.ds:
        result.issues.append(
            "No DS record — domain is not signed with DNSSEC, so resolvers cannot "
            "verify its DNS answers"
        )

    return result


def display(result: DnsResult) -> None:
    w = 60
    print(f"\n{'─'*w}")
    print("  DNS ENUMERATION")
    print(f"{'─'*w}")
    _section("A",     result.a)
    _section("AAAA",  result.aaaa)
    _section("MX",    result.mx)
    if is_null_mx(result.mx):
        print(f"  {'':6}  (null MX: the domain declares that it accepts no mail)")
    _section("NS",    result.ns)
    _section("TXT",   result.txt)
    if result.soa:
        print(f"  SOA   : {result.soa}")
    if result.spf:
        print(f"  SPF   : ✅ {result.spf}")
    else:
        print("  SPF   : ❌ not found")
    if result.dmarc:
        print(f"  DMARC : ✅ {result.dmarc}")
    else:
        print("  DMARC : ❌ not found")
    if result.caa:
        note = ""
        if result.caa_source and result.caa_source != result.caa_host:
            note = f"  (inherited from {result.caa_source})"
        print(f"  CAA   : ✅ {'; '.join(result.caa)}{note}")
    else:
        print("  CAA   : ❌ not found")
    if result.ds:
        print(f"  DS    : ✅ {'; '.join(result.ds)}")
    else:
        print("  DS    : ❌ not found (not signed with DNSSEC)")
    if result.issues:
        print(f"\n  ⚠️  Issues:")
        for issue in result.issues:
            print(f"    - {issue}")
    print(f"{'─'*w}\n")


def _section(label: str, values: list[str]) -> None:
    if not values:
        return
    pad = 6
    for i, v in enumerate(values):
        prefix = f"  {label:<{pad}}" if i == 0 else f"  {'':{pad}}"
        print(f"{prefix}: {v}")
