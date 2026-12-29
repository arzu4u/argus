"""
Morning Triage — answers "what should I care about today" instead of
"here is today's data." Ranks by signals Argus genuinely has:
known exploitation, CVSS, watchlist matches, source corroboration, and
new/rising entities from the history store.

Exploitation comes from CISA's KEV list and from EPSS, never from a
guess. Similarity to past incidents is not claimed: there is no method for it yet. Rather than have an LLM
assert them convincingly, this module says so explicitly. See
KNOWN_GAPS below and in HELP.md.
"""
from __future__ import annotations
import sqlite3

from core.history_store import describe_rise
from core.match import mentions

KNOWN_GAPS = [
    "Whether YOU run the affected software (Argus has no list of your systems; use the watchlist for names that you run)",
    "Similarity to past incidents (needs a similarity/clustering method over history — not built yet)",
]

SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def _cve_priority(cve: dict, watchlist: list[str]) -> dict:
    """Score + real reasons for one CVE, from data we actually have."""
    reasons = []
    score = 0.0
    known = cve.get("exploited")
    if known:
        score += 60         # more than the best CVSS rating alone can give
        reasons.append(f"Used by attackers: on CISA's list since {known['added']}" + (f", to be fixed by {known['due']}" if known.get("due") else ""))
        if known["ransomware"]:
            score += 10
            reasons.append("Used in ransomware attacks")
    chance = cve.get("epss")
    if chance is not None:
        score += 20 * chance
        if chance >= 0.1:
            reasons.append(f"{chance:.0%} chance of being exploited in the next 30 days (EPSS)")
    score += SEVERITY_SCORE.get(cve.get("severity", "UNKNOWN"), 0) * 10 + (cve.get("score") or 0)
    if cve.get("score") is not None:
        reasons.append(f"CVSS {cve['score']} ({cve.get('severity', 'UNKNOWN')})")
    elif not known:
        reasons.append("Not rated yet")

    text = " ".join([cve.get("description") or "", *cve.get("affected_products", [])])
    matched_terms = [w for w in watchlist if mentions(w, text)]
    if matched_terms:
        score += 30
        reasons.append(f"Matches watchlist: {', '.join(matched_terms)}")

    return {"id": cve["id"], "score": round(score, 1), "reasons": reasons, "raw": cve}


def _entity_priority(name: str, trend: dict, source_count: int = 1) -> dict:
    """
    Score + real reasons for one entity, from history-store trend data.
    Handles every value get_trend() can actually return (new, rising,
    stable, falling, insufficient_data) — a prior version only handled
    "new"/"rising" and silently produced an empty reasons list for
    "insufficient_data" (the normal case for an entity seen exactly
    once), which rendered as a bare "Name:" with nothing after it.
    """
    reasons = []
    score = 0.0
    t = trend["trend"]

    if t == "new":
        score += 10
        reasons.append("First time seen")
    elif t == "insufficient_data":
        # Entities from get_new_entities() are new by construction (their
        # earliest observation falls in the window) even if get_trend()
        # hasn't accumulated enough history to say more than that yet.
        score += 8
        reasons.append("First time seen")
    elif t == "rising":
        score += 5 + min(trend.get("ratio") or 1, 10)
        reasons.append("Rising: " + describe_rise(trend))
    elif t == "falling":
        reasons.append(f"Falling: {trend.get('ratio', '?')}x vs prior period")
    elif t == "stable":
        reasons.append("Stable — no notable change")
    else:
        # Defensive fallback so reasons is NEVER empty, even if get_trend()
        # is extended later with a value this function doesn't know about yet.
        reasons.append(trend.get("reason", f"trend: {t}"))

    if source_count > 1:
        score += source_count * 2
        reasons.append(f"Corroborated by {source_count} independent sources")

    return {"name": name, "score": round(score, 1), "reasons": reasons, "trend": t}


def build_triage(cve_hours: int = 24, watchlist: list[str] | None = None,
                  top_n: int = 3, new_entity_window_days: int = 1,
                  trending_window_days: int = 7) -> dict:
    from core import service

    watchlist = watchlist or []

    try:
        cves = service.get_cves(hours=cve_hours)
    except Exception as e:
        cves = []
        cve_error = str(e)
    else:
        cve_error = None

    exploited = service.get_exploited(days=max(7, -(-cve_hours // 24)))
    new_ids = {c["id"] for c in cves}
    cves = cves + [c for c in exploited["cves"] if c["id"] not in new_ids]

    scored_cves = [_cve_priority(c, watchlist) for c in cves]
    scored_cves.sort(key=lambda c: c["score"], reverse=True)

    new_entities = []
    trending_entities = []
    history_error = None
    try:
        new_names = service.get_new_entities(window_days=new_entity_window_days)
        for name in new_names[:top_n]:
            trend = service.get_trend(name, window_days=trending_window_days)
            new_entities.append(_entity_priority(name, trend))

        for t in service.get_trending(top_n=top_n * 2, window_days=trending_window_days):
            trending_entities.append(_entity_priority(t["entity"], t))
    except sqlite3.Error as e:
        history_error = str(e)

    trending_entities.sort(key=lambda e: e["score"], reverse=True)

    return {
        "investigate_cves": scored_cves[:top_n],
        "deprioritized_cve_count": max(0, len(scored_cves) - top_n),
        "new_entities": new_entities[:top_n],
        "trending_entities": trending_entities[:top_n],
        "known_gaps": KNOWN_GAPS,
        "cve_fetch_error": cve_error,
        "exploited_error": exploited["problem"],
        "history_error": history_error,
    }
