"""
Alerting — the layer that separates 'security monitoring' from
plain OSINT/news aggregation. Flags things that need eyes on them now
instead of waiting for the next daily brief.
"""
from __future__ import annotations
from dataclasses import dataclass

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


@dataclass
class Alert:
    kind: str          # "cve" | "entity_spike" | "watchlist_match"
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


def check_watchlist(entities: list[dict], watchlist: list[str]) -> list[Alert]:
    """Flag when a tracked term (an org, a threat actor, a product you care
    about) shows up in freshly ingested entities."""
    alerts = []
    watch_lower = {w.lower() for w in watchlist}
    for e in entities:
        if e["name"].lower() in watch_lower:
            alerts.append(Alert(
                kind="watchlist_match",
                subject=e["name"],
                severity="MEDIUM",
                detail=f"Mentioned in source: {e.get('source', 'unknown')}",
            ))
    return alerts
