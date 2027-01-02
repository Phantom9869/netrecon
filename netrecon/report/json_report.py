"""Export a ReconReport to JSON."""
import json
from datetime import datetime
from ..models import ReconReport
from .io import atomic_write_text


def _serial(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Not JSON serializable: {type(obj)}")


def _dns_dict(d):
    if not d: return None
    return {"a": d.a, "aaaa": d.aaaa, "mx": d.mx, "ns": d.ns, "txt": d.txt,
            "soa": d.soa, "spf": d.spf, "dmarc": d.dmarc, "caa": d.caa, "caa_source": d.caa_source, "ds": d.ds, "issues": d.issues}


def _ssl_dict(s):
    if not s: return None
    return {"valid": s.valid, "subject": s.subject, "issuer": s.issuer,
            "expiry": s.expiry.isoformat() if s.expiry else None,
            "days_left": s.days_left, "validity_days": s.validity_days, "tls_version": s.tls_version,
            "cipher": s.cipher, "san": s.san, "issues": s.issues}


def _headers_dict(h):
    if not h: return None
    return {"grade": h.grade, "score": h.score, "max_score": h.max_score,
            "present": h.present, "missing": h.missing, "details": h.details}


def _whois_dict(w):
    if not w: return None
    return {"registrar": w.registrar,
            "created":  w.created.isoformat()  if w.created  else None,
            "expires":  w.expires.isoformat()  if w.expires  else None,
            "updated":  w.updated.isoformat()  if w.updated  else None,
            "nameservers": w.nameservers, "emails": w.emails,
            "days_until_expiry": w.days_until_expiry, "issues": w.issues}


def _web_dict(web):
    if web is None:
        return None
    return {
        "base_url": web.base_url,
        "findings": [
            {"path": item.path, "url": item.url, "status": item.status,
             "severity": item.severity, "reason": item.reason}
            for item in web.findings
        ],
        "technologies": [
            {"name": tech.name, "evidence": tech.evidence}
            for tech in web.technologies
        ],
        "leads": [
            {"source": lead.source, "path": lead.path}
            for lead in web.leads
        ],
        "errors": list(web.errors),
    }


def save(report: ReconReport, path: str) -> None:
    data = {
        "target":     report.target,
        "scanned_at": report.scanned_at.isoformat(),
        "dns":        _dns_dict(report.dns),
        "ssl":        _ssl_dict(report.ssl),
        "headers":    _headers_dict(report.headers),
        "whois":      _whois_dict(report.whois),
        "subdomains": report.subdomains,
        "subdomain_ips": report.subdomain_ips,
        "subdomain_takeovers": report.subdomain_takeovers,
        "ports":      [{"port": p.port, "state": p.state,
                        "service": p.service, "banner": p.banner,
                        "product": p.product, "version": p.version,
                        "findings": list(p.findings)}
                       for p in report.ports],
        "web_exposure": _web_dict(report.web_exposure),
        "errors": report.errors,
    }
    atomic_write_text(path, json.dumps(data, indent=2, default=_serial))
    print(f"  JSON report → '{path}'")
