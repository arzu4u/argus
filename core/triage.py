"""
Morning Triage — answers "what should I care about today" instead of
"here is today's data." Ranks by signals Argus genuinely has:
CVSS severity/score, watchlist matches, source corroboration, and
new/rising entities from the history store.

Deliberately does NOT claim exploit-availability or "similar to a past
incident" — those need real data sources (a CISA KEV feed, a
similarity method) that don't exist yet. Rather than have an LLM
assert them convincingly, this module says so explicitly. See
KNOWN_GAPS below and in HELP.md.
"""
from __future__ import annotations

KNOWN_GAPS = [
    "Exploit-in-the-wild status (would need CISA KEV catalog or EPSS — not fetched yet)",
    "Similarity to past incidents (needs a similarity/clustering method over history — not built yet)",
]

SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def _cve_priority(cve: dict, watchlist: list[str]) -> dict:
    """Score + real reasons for one CVE, from data we actually have."""
    reasons = []
    score = SEVERITY_SCORE.get(cve.get("severity", "UNKNOWN"), 0) * 10
    score += (cve.get("score") or 0)  # raw CVSS 0-10 as a tiebreaker

    reasons.append(f"CVSS {cve.get('score', 'n/a')} ({cve.get('severity', 'UNKNOWN')})")

    desc = (cve.get("description") or "").lower()
    matched_terms = [w for w in watchlist if w.lower() in desc]
    if matched_terms:
        score += 15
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
        score += 5 + min(trend.get("ratio", 1), 10)
        reasons.append(f"Rising: {trend.get('ratio', '?')}x vs prior period "
                        f"({trend.get('recent_count')} recent vs {trend.get('older_count')} prior)")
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

    scored_cves = [_cve_priority(c, watchlist) for c in cves]
    scored_cves.sort(key=lambda c: c["score"], reverse=True)

    new_entities = []
    trending_entities = []
    try:
        new_names = service.get_new_entities(window_days=new_entity_window_days)
        for name in new_names:
            trend = service.get_trend(name, window_days=trending_window_days)
            new_entities.append(_entity_priority(name, trend))

        trending = service.get_trending(top_n=top_n * 2, window_days=trending_window_days)
        for t in trending:
            trend = {"trend": t["trend"], "ratio": t["ratio"],
                      "recent_count": t["recent_count"], "older_count": t["older_count"]}
            trending_entities.append(_entity_priority(t["entity"], trend))
    except Exception:
        pass  # history store may not exist yet on a fresh install — not fatal

    trending_entities.sort(key=lambda e: e["score"], reverse=True)

    return {
        "investigate_cves": scored_cves[:top_n],
        "deprioritized_cve_count": max(0, len(scored_cves) - top_n),
        "new_entities": new_entities[:top_n],
        "trending_entities": trending_entities[:top_n],
        "known_gaps": KNOWN_GAPS,
        "cve_fetch_error": cve_error,
    }
