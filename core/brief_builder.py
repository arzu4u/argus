"""
Brief builder — JSON is the canonical data model. Markdown/HTML/PDF
in renderers.py are presentation layers over this same structure,
never separate logic paths. If a number or fact needs to change,
change it here once; every output format picks it up.

Schema (what build_brief() returns):
{
  "generated_at": ISO timestamp,
  "summary": {"critical": n, "high": n, "medium": n, "low": n},
  "findings": [
    {
      "entity": str, "category": str, "importance": str,
      "confidence": float 0-1,   # computed heuristic, see _confidence()
      "source_count": int, "sources": [str],
      "explanation": str, "why": [str], "audience": [str],
      "recommended_action": str, "trend": str
    }, ...
  ],
  "notes": [str],            # what could not be loaded
  "exploited": [{"id", "added", "due", "ransomware", "detail"}],   # CISA, last 7 days or more
  "cve_alerts": [{"id": str, "severity": str, "detail": str}],
  "watchlist_hits": [...],
  "graph_highlights": [[name, degree], ...],
  "references": [str]   # source names this brief drew from
}
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path

ENTITIES_FILE = Path(__file__).resolve().parents[1] / "data" / "entities.json"
IMPORTANCE_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _confidence(entity: dict) -> float:
    """
    A computed heuristic, NOT a probability and NOT asked of the model.
    Based on two real signals: how many independent sources corroborated
    it (source_count) and how reliable those sources are configured to
    be (source_weight from sources.yaml). Deliberately capped and rounded
    so it doesn't masquerade as more precise than it is.
    """
    source_count = entity.get("source_count", 1)
    weight = entity.get("source_weight", 0.5)
    raw = 0.3 + (0.15 * min(source_count, 4)) + (0.25 * weight)
    return round(min(raw, 0.95), 2)


def build_brief(cve_hours: int = 24, watchlist: list[str] | None = None) -> dict:
    from core import service
    from core.alerts import check_cves, check_watchlist, check_watchlist_cves
    from core.graph import KnowledgeGraph

    entities = json.loads(ENTITIES_FILE.read_text()) if ENTITIES_FILE.exists() else []
    watchlist = watchlist or []
    notes = []

    try:
        cves = service.get_cves(hours=cve_hours)
    except Exception as e:
        notes.append(f"New CVEs could not be loaded: {e}")
        cves = []
    exploited = service.get_exploited(days=max(7, -(-cve_hours // 24)))
    if exploited["problem"]:
        notes.append(exploited["problem"])
    cve_alerts = check_cves(cves)
    new_ids = {c["id"] for c in cves}
    watchlist_hits = check_watchlist(entities, watchlist) + check_watchlist_cves(
        cves + [c for c in exploited["cves"] if c["id"] not in new_ids], watchlist)

    kg = KnowledgeGraph()
    kg.build(entities)
    graph_highlights = kg.most_connected(top_n=10)

    # Only entities that went through --enrich have "importance" —
    # un-enriched entities aren't findings, they're just raw extraction.
    findings = []
    references = set()
    for e in entities:
        if "importance" not in e or e.get("grounded") is False:
            continue
        finding = {
            "entity": e["name"],
            "category": e.get("category", "Unknown"),
            "importance": e.get("importance", "Low"),
            "confidence": _confidence(e),
            "source_count": e.get("source_count", 1),
            "sources": [e.get("source", "unknown")],
            "explanation": e.get("plain_english", ""),
            "why": e.get("reason", []),
            "audience": e.get("audience", []),
            "recommended_action": e.get("recommended_action", ""),
            "trend": e.get("trend", "not available yet"),
        }
        findings.append(finding)
        references.add(e.get("source", "unknown"))

    # de-dupe findings by entity name (same entity may appear from
    # multiple source rows in entities.json)
    seen = {}
    for f in findings:
        if f["entity"] not in seen:
            seen[f["entity"]] = f
        else:
            seen[f["entity"]]["sources"] = list(set(seen[f["entity"]]["sources"] + f["sources"]))
    findings = sorted(seen.values(), key=lambda f: IMPORTANCE_ORDER.get(f["importance"], 9))

    summary_breakdown = {
        "entity_findings": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "cve_alerts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
    }
    for f in findings:
        key = f["importance"].lower()
        if key in summary_breakdown["entity_findings"]:
            summary_breakdown["entity_findings"][key] += 1
    for a in cve_alerts:
        key = a.severity.lower()
        if key in summary_breakdown["cve_alerts"]:
            summary_breakdown["cve_alerts"][key] += 1

    # Top-line summary blends both signal types into one headline count.
    # They're measured differently (CVSS-based severity vs. an LLM's
    # contextual judgment) — summary_breakdown keeps them separable for
    # anyone who wants to see which is driving the number.
    summary = {
        level: summary_breakdown["entity_findings"][level] + summary_breakdown["cve_alerts"][level]
        for level in ("critical", "high", "medium", "low")
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "summary_breakdown": summary_breakdown,
        "findings": findings,
        "notes": notes,
        "exploited": [{"id": c["id"], "added": c["exploited"]["added"], "due": c["exploited"]["due"],
                       "ransomware": c["exploited"]["ransomware"], "detail": c["description"]} for c in exploited["cves"]],
        "cve_alerts": [{"id": a.subject, "severity": a.severity, "detail": a.detail} for a in cve_alerts],
        "watchlist_hits": [{"entity": a.subject, "detail": a.detail} for a in watchlist_hits],
        "graph_highlights": graph_highlights,
        "references": sorted(references),
    }
