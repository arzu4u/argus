"""
Temporal store — every fetch run appends observations here instead of
overwriting a snapshot (that's still what entities.json is: the latest
snapshot, kept for backward compatibility with existing code). This is
what unblocks velocity, trend, "what's new today", "what's rising" —
none of which are answerable from a single snapshot, no matter how
good the enrichment or graph on top of it is.

One append-only table, queried with aggregates, rather than
maintaining separate running-total columns that could drift out of
sync with the raw data. At the scale a personal OSINT tool runs at
(dozens to low thousands of entities per fetch, a handful of fetches
a day), querying the raw table directly is fast enough — no need for
the complexity of maintained aggregates.
"""
from __future__ import annotations
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "history.db"


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_name TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            source TEXT,
            source_weight REAL,
            observed_at TEXT NOT NULL,
            fetch_run_id TEXT NOT NULL
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_entity_name ON observations(entity_name)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_observed_at ON observations(observed_at)")
    conn.commit()
    return conn


def new_fetch_run_id() -> str:
    return f"{datetime.now(timezone.utc).isoformat()}_{uuid.uuid4().hex[:8]}"


def record_observations(entities: list[dict], fetch_run_id: str | None = None) -> str:
    """Appends one row per entity from this fetch. Returns the
    fetch_run_id used (generated if not passed), so callers can
    correlate this run's entities.json with its history rows."""
    fetch_run_id = fetch_run_id or new_fetch_run_id()
    now = datetime.now(timezone.utc).isoformat()
    conn = _connect()
    try:
        conn.executemany(
            """INSERT INTO observations
               (entity_name, entity_type, source, source_weight, observed_at, fetch_run_id)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [(e["name"], e["type"], e.get("source"), e.get("source_weight", 0.5), now, fetch_run_id)
             for e in entities],
        )
        conn.commit()
    finally:
        conn.close()
    return fetch_run_id


def get_entity_history(entity_name: str) -> dict:
    """first_seen, last_seen, total mentions, and a simple day-by-day
    count for the last 30 days — the raw material trend/velocity are
    computed from."""
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT MIN(observed_at), MAX(observed_at), COUNT(*) FROM observations WHERE entity_name = ?",
            (entity_name,),
        ).fetchone()
        first_seen, last_seen, total = row
        if total == 0:
            return {"entity": entity_name, "found": False}

        cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        daily = conn.execute(
            """SELECT substr(observed_at, 1, 10) as day, COUNT(*)
               FROM observations WHERE entity_name = ? AND observed_at >= ?
               GROUP BY day ORDER BY day""",
            (entity_name, cutoff),
        ).fetchall()
        return {
            "entity": entity_name, "found": True,
            "first_seen": first_seen, "last_seen": last_seen,
            "total_mentions": total,
            "daily_counts": [{"day": d, "count": c} for d, c in daily],
        }
    finally:
        conn.close()


def get_trend(entity_name: str, window_days: int = 7) -> dict:
    """
    Compares mention count in the most recent half of the window
    against the older half. Returns one of: "new" (first observation
    is inside this window — there's no "before" to compare against),
    "rising", "falling", "stable", or "insufficient_data" (fewer than
    2 total observations — a single mention isn't a trend either way).

    This is a deliberately simple heuristic (a ratio test on two
    windows), not a statistical time-series model — appropriate given
    the actual data volume a personal OSINT tool accumulates.
    """
    conn = _connect()
    try:
        now = datetime.now(timezone.utc)
        window_start = now - timedelta(days=window_days)
        midpoint = now - timedelta(days=window_days / 2)

        first_seen_row = conn.execute(
            "SELECT MIN(observed_at) FROM observations WHERE entity_name = ?", (entity_name,)
        ).fetchone()
        first_seen = first_seen_row[0]
        if first_seen is None:
            return {"entity": entity_name, "trend": "insufficient_data", "reason": "never observed"}

        total = conn.execute(
            "SELECT COUNT(*) FROM observations WHERE entity_name = ?", (entity_name,)
        ).fetchone()[0]
        if total < 2:
            return {"entity": entity_name, "trend": "insufficient_data",
                     "reason": "only one observation on record"}

        if first_seen >= midpoint.isoformat():
            return {"entity": entity_name, "trend": "new",
                     "reason": f"first observed within the last {window_days // 2} days — no prior period to compare"}

        older_count = conn.execute(
            "SELECT COUNT(*) FROM observations WHERE entity_name = ? AND observed_at >= ? AND observed_at < ?",
            (entity_name, window_start.isoformat(), midpoint.isoformat()),
        ).fetchone()[0]
        recent_count = conn.execute(
            "SELECT COUNT(*) FROM observations WHERE entity_name = ? AND observed_at >= ?",
            (entity_name, midpoint.isoformat()),
        ).fetchone()[0]

        if older_count == 0 and recent_count == 0:
            return {"entity": entity_name, "trend": "stable", "reason": "no mentions in this window"}
        if older_count == 0:
            return {"entity": entity_name, "trend": "rising", "reason": "seen before, silent in the prior period, now back",
                    "recent_count": recent_count, "older_count": 0, "ratio": None}

        ratio = recent_count / older_count
        if ratio > 1.3:
            trend = "rising"
        elif ratio < 0.7:
            trend = "falling"
        else:
            trend = "stable"
        return {"entity": entity_name, "trend": trend,
                "recent_count": recent_count, "older_count": older_count, "ratio": round(ratio, 2)}
    finally:
        conn.close()


def get_trending(top_n: int = 10, window_days: int = 7) -> list[dict]:
    """Entities with the biggest recent-vs-older mention increase,
    across everything with enough history to compute a real trend
    (skips "new"/"insufficient_data" — those aren't a ranking, they're
    a different category, surfaced separately by get_new_entities)."""
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=window_days)).isoformat()
    middle = (now - timedelta(days=window_days / 2)).isoformat()
    conn = _connect()
    try:
        rows = conn.execute(
            """SELECT entity_name, SUM(observed_at >= ?) AS recent, SUM(observed_at >= ? AND observed_at < ?) AS older
               FROM observations GROUP BY entity_name HAVING COUNT(*) >= 2 AND MIN(observed_at) < ? AND recent > 1.3 * older""",
            (middle, start, middle, middle)).fetchall()
    finally:
        conn.close()
    found = [{"entity": name, "trend": "rising", "recent_count": recent, "older_count": older,
              "ratio": round(recent / older, 2) if older else None} for name, recent, older in rows]
    found.sort(key=lambda t: (-(t["recent_count"] / max(t["older_count"], 1)), t["entity"]))
    return found[:top_n]


def describe_rise(t: dict) -> str:
    counts = f"{t['recent_count']} recent, {t['older_count']} before"
    return f"back after a silence ({counts})" if t.get("ratio") is None else f"{t['ratio']}x ({counts})"


def get_new_entities(window_days: int = 1) -> list[str]:
    """Entities whose first-ever observation was within the window —
    "what's new today" from your own critique, answerable now."""
    conn = _connect()
    try:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=window_days)).isoformat()
        rows = conn.execute(
            """SELECT entity_name FROM observations
               GROUP BY entity_name HAVING MIN(observed_at) >= ?
               ORDER BY MIN(observed_at) DESC""",
            (cutoff,),
        ).fetchall()
        return [r[0] for r in rows]
    finally:
        conn.close()
