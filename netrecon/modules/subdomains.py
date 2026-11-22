"""
Threaded subdomain brute-forcer.
Detects live hosts and dangling CNAME subdomain-takeover signatures.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import dns.exception
import dns.resolver

from ..models import SubdomainResult
from ..target import normalize_host

# CNAME suffixes of services that can be claimed when the record is dangling.
# Values are hints, not confirmation that a takeover is possible.
_TAKEOVER_SIGS: dict[str, str] = {
    "amazonaws.com": "AWS S3/EB — bucket may be unclaimed",
    "github.io": "GitHub Pages — page may be unclaimed",
    "herokuapp.com": "Heroku — app may be deleted",
    "azurewebsites.net": "Azure — app service may be deleted",
    "netlify.app": "Netlify — site may be unclaimed",
    "vercel.app": "Vercel — deployment may be deleted",
    "pantheonsite.io": "Pantheon — site may be unclaimed",
    "fastly.net": "Fastly — service may be unclaimed",
    "ghost.io": "Ghost — blog may be unclaimed",
    "readme.io": "Readme.io — project may be deleted",
}

def _bundled_wordlist() -> Path:
    package = Path(__file__).resolve().parent.parent / "wordlists" / "common.txt"
    if package.is_file():
        return package
    return Path(__file__).resolve().parents[2] / "wordlists" / "common.txt"


DEFAULT_WORDLIST = _bundled_wordlist()


def _make_resolver(timeout: float = 2.0) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    return resolver


def _suffix_match(hostname: str, suffix: str) -> bool:
    host = hostname.lower().rstrip(".")
    sig = suffix.lower().rstrip(".")
    return host == sig or host.endswith("." + sig)


def takeover_hint(cname: str) -> str | None:
    """Return a service label when *cname* is a known takeover suffix."""
    target = (cname or "").rstrip(".")
    if not target:
        return None
    for sig, label in _TAKEOVER_SIGS.items():
        if _suffix_match(target, sig):
            return label
    return None


def _query(resolver: dns.resolver.Resolver, name: str, rdtype: str) -> list[str]:
    try:
        answers = resolver.resolve(name, rdtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []
    if rdtype == "CNAME":
        return [str(item.target).rstrip(".") for item in answers]
    return [str(item).rstrip(".") for item in answers]


def _probe(subdomain: str) -> tuple[str, list[str], str | None, str | None] | None:
    """Resolve one name with a private resolver (Resolver is not thread-safe)."""
    resolver = _make_resolver()
    cname = (_query(resolver, subdomain, "CNAME") or [None])[0]
    ips = _query(resolver, subdomain, "A") + _query(resolver, subdomain, "AAAA")
    hint = None
    if cname and not ips:
        label = takeover_hint(cname)
        if label:
            hint = f"{label}  (dangling CNAME → {cname})"
    if not ips and not hint:
        return None
    return subdomain, ips, cname, hint


def _load_words(path: Path) -> list[str]:
    words: list[str] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        words.append(text)
    return words


def run(
    target: str,
    wordlist: str | Path | None = None,
    threads: int = 50,
) -> SubdomainResult:
    """
    Brute-force subdomains of *target* using *wordlist*.

    A name is reported when it has A/AAAA records, or when it has a dangling
    CNAME that matches a known service suffix. Takeover hints are only added
    in that dangling case — a live CNAME to Heroku or GitHub Pages is not
    flagged just because the suffix matches.
    """
    result = SubdomainResult()
    target = normalize_host(target)
    wl_path = Path(wordlist) if wordlist else DEFAULT_WORDLIST
    if not wl_path.exists():
        raise FileNotFoundError(f"Wordlist not found: '{wl_path}'")
    if threads < 1:
        raise ValueError("threads must be >= 1")

    words = _load_words(wl_path)
    subdomains = [f"{word}.{target.rstrip('.')}" for word in words]
    total = len(subdomains)

    print(f"  Checking {total} subdomains on {target} ({threads} threads)…\n")

    done = 0
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(_probe, sub) for sub in subdomains]
        for future in as_completed(futures):
            done += 1
            item = future.result()
            if item:
                sub, ips, _cname, hint = item
                if ips:
                    result.found[sub] = ips
                    print(f"  [FOUND] {sub:<45} {', '.join(ips)}")
                if hint:
                    result.takeovers[sub] = hint
                    print(f"  [TAKEOVER?] {sub:<41} {hint}")
            if done % 200 == 0 or done == total:
                print(f"  {done}/{total} checked…", end="\r", flush=True)

    print(f"\n  Done — {len(result.found)} live subdomain(s) found\n")

    if result.takeovers:
        print("  🔴 POSSIBLE SUBDOMAIN TAKEOVERS:")
        for sub, hint in result.takeovers.items():
            print(f"    ⚠️  {sub}")
            print(f"       {hint}")
        print()

    return result


def display(result: SubdomainResult | dict[str, list[str]]) -> None:
    if isinstance(result, dict):
        result = SubdomainResult(found=result)
    w = 60
    print(f"\n{'─'*w}")
    print(f"  SUBDOMAINS  ({len(result.found)} found)")
    print(f"{'─'*w}")
    for sub, ips in sorted(result.found.items()):
        print(f"  {sub:<45} {', '.join(ips)}")
    if result.takeovers:
        print()
        print("  🔴 Possible takeovers:")
        for sub, hint in sorted(result.takeovers.items()):
            print(f"    {sub}")
            print(f"      {hint}")
    print(f"{'─'*w}\n")
