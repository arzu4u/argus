"""
Alerting — the layer that separates 'security monitoring' from
plain OSINT/news aggregation. Flags things that need eyes on them now
instead of waiting for the next daily brief.
"""
from __future__ import annotations
from dataclasses import dataclass

from core.match import mentions

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


@dataclass
class Alert:
    kind: str          # "exploited" | "cve" | "watchlist_cve" | "watchlist_match"
    subject: str
    severity: str
    detail: str
    score: float | None = None  # CVSS base score, when the source has one (CVEs only)


def check_cves(cves: list[dict], threshold: str = "HIGH") -> list[Alert]:
    cutoff = SEVERITY_ORDER[threshold]
    alerts = []
    for cve in cves:
        if SEVERITY_ORDER.get(cve["severity"], 0) >= cutoff:
            alerts.append(Alert(
                kind="cve",
                subject=cve["id"],
                severity=cve["severity"],
                detail=cve["description"][:200],
                score=cve.get("score"),
            ))
    return alerts


def check_exploited(cves: list[dict]) -> list[Alert]:
    """Attackers already use these, so they come first, whatever their rating says."""
    return [Alert(kind="exploited", subject=c["id"], severity="CRITICAL", score=c.get("score"),
                  detail=f"Used by attackers (CISA, {c['exploited']['added']}). {c['description']}"[:300])
            for c in cves if c.get("exploited")]


def check_watchlist_cves(cves: list[dict], watchlist: list[str]) -> list[Alert]:
    """A CVE about something on the watchlist, also below the threshold or without a rating."""
    alerts = []
    for c in cves:
        text = " ".join([c["description"], *c.get("affected_products", [])])
        hits = [w for w in watchlist if mentions(w, text)]
        if hits:
            alerts.append(Alert(kind="watchlist_cve", subject=c["id"], score=c.get("score"),
                                severity=c["severity"] if c["severity"] != "UNKNOWN" else "MEDIUM",
                                detail=f"About {', '.join(hits)}. {c['description']}"[:300]))
    return alerts


def check_watchlist(entities: list[dict], watchlist: list[str]) -> list[Alert]:
    """A tracked name (organization, attacker, product) in the news that was read. One alert for each name and source."""
    found = {}
    for e in entities:
        for w in watchlist:
            if mentions(w, e["name"]):
                found.setdefault((e["name"], e.get("source", "unknown")), e)
    return [Alert(kind="watchlist_match", subject=name, severity="MEDIUM", detail=f"Mentioned in source: {source}")
            for name, source in found]
