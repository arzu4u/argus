"""
Service layer — the actual "Argus Core" from the diagram: fetch,
graph, alerts, brief, all as plain functions that return data. No
print()s, no argparse. cli.py and streamlit_app.py are both just
callers into this file — neither one contains business logic.

If a bug needs fixing or a rule changes, it changes once, here.
"""
from __future__ import annotations
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

ENTITIES_FILE = Path(__file__).resolve().parents[1] / "data" / "entities.json"


def load_entities() -> list[dict]:
    if ENTITIES_FILE.exists():
        return json.loads(ENTITIES_FILE.read_text())
    return []


def save_entities(entities: list[dict]) -> None:
    ENTITIES_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENTITIES_FILE.write_text(json.dumps(entities, indent=2))


def fetch_sources(category: str | None = None, enrich: bool = False,
                   enrich_limit: int = 5) -> dict:
    """
    Returns {"entities": [...], "log": [str, ...], "enriched": [...]}.
    `log` is plain text lines describing what happened — the CLI
    prints them, the dashboard displays them in a status box. Neither
    caller has to know HOW fetching works, just what happened.
    """
    from config.settings import load_sources
    from connectors.web_connector import WebConnector

    log = []
    conn = WebConnector()
    sources = load_sources()
    if category:
        sources = [s for s in sources if s.category == category]
    sources = [s for s in sources if s.kind in ("web", "rss")]

    all_entities = []
    for source in sources:
        log.append(f"Fetching: {source.name} ({source.url})")
        try:
            pages = conn.collect_feed(source.url) if source.kind == "rss" else [conn.collect(source.url)]
        except Exception as e:
            log.append(f"  [!] Failed: {e}")
            continue
        entities = []
        for number, page in enumerate(pages):
            for e in conn.extract_entities(page["text"], source=source.name):
                # Far apart, so that the graph never links names of two different articles.
                entities.append({**e, "position": e["position"] + number * 1_000_000, "url": page["url"]})
        if not entities:
            log.append("  [!] The page was read, but nothing was found in it. Its layout may have changed.")
        for e in entities:
            e["source_weight"] = source.weight
        log.append(f"  -> {len(entities)} entities extracted")
        all_entities.extend(entities)

    enriched_result = []
    if all_entities:
        from core import history_store
        history_store.record_observations(all_entities)
        log.append(f"Recorded {len(all_entities)} observations to history store")

    if enrich:
        from core.enrichment import enrich_batch
        from core import history_store

        term_counts, term_sources = {}, {}
        for e in all_entities:
            if e["type"] == "Term":
                term_counts[e["name"]] = term_counts.get(e["name"], 0) + 1
                term_sources.setdefault(e["name"], set()).add(e["source"])

        candidates = [e for e in all_entities if e["type"] == "Term"]
        candidates.sort(key=lambda e: term_counts[e["name"]], reverse=True)

        picked, picked_names = [], set()
        for e in candidates:
            if e["name"] not in picked_names:
                picked.append(e)
                picked_names.add(e["name"])
            if len(picked) >= enrich_limit:
                break

        log.append(f"Enriching top {len(picked)} of {len(candidates)} candidate terms...")
        enriched = enrich_batch(picked, limit=len(picked))

        for e in enriched:
            n_sources = len(term_sources.get(e["name"], set()))
            e["mention_count"] = term_counts.get(e["name"], 1)
            e["source_count"] = n_sources
            e["corroboration"] = "single source" if n_sources <= 1 else f"{n_sources} independent sources"
            e["trend_info"] = history_store.get_trend(e["name"])
            e["trend"] = e["trend_info"]["trend"]

        enriched_by_name = {e["name"]: e for e in enriched}
        all_entities = [enriched_by_name.get(e["name"], e) if e["name"] in picked_names else e
                         for e in all_entities]
        enriched_result = enriched

    save_entities(all_entities)
    log.append(f"Saved {len(all_entities)} entities to {ENTITIES_FILE}")
    return {"entities": all_entities, "log": log, "enriched": enriched_result}


def get_cves(hours: int = 24) -> list[dict]:
    """New CVEs. "exploited" is CISA's entry or None, "epss" the chance of exploitation or None."""
    from connectors.cve_connector import CVEConnector
    from connectors.exploited_connector import load_epss, load_kev
    cves = CVEConnector().collect(since_hours=hours)
    known, _ = load_kev()
    chance, _ = load_epss([c["id"] for c in cves])
    return [{**c, "exploited": known.get(c["id"]), "epss": chance.get(c["id"])} for c in cves]


def get_exploited(days: int = 7) -> dict:
    """Holes that CISA added to its list of really exploited ones in the last days. They are often older CVEs,
    which a look at new CVEs never shows. Returns {"cves": [...], "problem": str or None}."""
    from connectors.exploited_connector import load_epss, load_kev
    known, problem = load_kev()
    since = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
    recent = sorted(((i, e) for i, e in known.items() if e["added"] >= since), key=lambda x: (x[1]["added"], x[0]), reverse=True)
    chance, _ = load_epss([i for i, _ in recent])
    return {"problem": problem, "cves": [{
        "id": i, "description": f"{e['product']}: {e['description']}", "severity": "UNKNOWN", "score": None, "published": None,
        "cwe_ids": e["cwe_ids"], "affected_products": [e["product"]], "exploited": e, "epss": chance.get(i)} for i, e in recent]}


def get_forecast(days: int = 30) -> dict:
    """How likely is it that CISA adds a hole of a maker to its list of really exploited ones in the next `days` days?
    For every maker that is already on the list. Also writes the forecasts down and judges the older ones.
    CISA's mark for ransomware is not used: it is added later, so in a test on the past it would give answers away."""
    from connectors.exploited_connector import copy_from, load_kev
    from core import forecast, forecast_log
    if not 7 <= days <= 180:
        raise ValueError("Choose 7 to 180 days.")
    known, problem = load_kev()
    today = datetime.now(timezone.utc).date().isoformat()
    as_of = (copy_from() or today) if problem else today         # an old copy knows nothing about the days since
    makers: dict[str, list[str]] = {}
    for e in known.values():
        if e["maker"]:
            makers.setdefault(e["maker"], []).append(e["added"])
    events = [(forecast.day(d), who, "exploited") for who, dates in makers.items() for d in dates]
    result = forecast.forecast(forecast.rows_from_events(events, "exploited", days, forecast.day(as_of)))
    question, log = f"kev/{days}", None
    try:
        if result["ok"]:
            forecast_log.write_down(question, as_of, result)
        if known:
            forecast_log.settle(question, makers, as_of)
        log = forecast_log.score(question)
    except sqlite3.Error as e:
        result["warnings"].append(f"The logbook of forecasts could not be used. {type(e).__name__}: {e}")
    return {**result, "list_problem": problem, "as_of": as_of, "days": days, "log": log}


def get_forecast_from_table(text: str, days: int = 30, target: str | None = None, as_of: str | None = None) -> dict:
    """The same for a table of your own, see core/forecast.py. A ValueError says what is wrong with the table."""
    from core import forecast
    rows, question, notes = forecast.rows_from_csv(text, days, target, as_of)
    result = forecast.forecast(rows)
    if result["ok"] and not result["forecasts"]:
        notes.append("Nothing to forecast: every line has an outcome. Leave the outcome empty in the lines you ask about.")
    return {**result, "warnings": notes + result["warnings"], "question": question}


def get_alerts(hours: int = 24, threshold: str = "HIGH", watchlist: list[str] | None = None) -> dict:
    """Returns {"alerts": [Alert, ...], "cves": [dict, ...], "log": [str, ...]}."""
    from core.alerts import check_cves, check_exploited, check_watchlist, check_watchlist_cves

    log = []
    try:
        cves = get_cves(hours)
    except Exception as e:
        log.append(f"[!] CVE fetch failed, continuing without it: {e}")
        cves = []
    exploited = get_exploited(days=max(1, -(-hours // 24)))
    if exploited["problem"]:
        log.append(f"[!] {exploited['problem']}")
    alerts = check_exploited(exploited["cves"])
    done = {a.subject for a in alerts}
    alerts += [a for a in check_cves(cves, threshold=threshold) if a.subject not in done]
    unrated = sum(c["severity"] == "UNKNOWN" for c in cves)
    if unrated:
        log.append(f"{unrated} of {len(cves)} new CVEs have no rating yet, so the threshold cannot judge them.")

    watchlist = [w for w in watchlist or [] if w.strip()]
    if watchlist:
        done = {a.subject for a in alerts}
        alerts += [a for a in check_watchlist_cves(cves, watchlist) if a.subject not in done]
    cves = cves + [c for c in exploited["cves"] if c["id"] not in {x["id"] for x in cves}]
    if watchlist:
        entities = load_entities()
        if not entities:
            log.append("No entities on file yet — run fetch first for watchlist matching.")
        alerts += check_watchlist(entities, watchlist)

    return {"alerts": alerts, "cves": cves, "log": log}


def get_graph(top_n: int = 10):
    """Returns (KnowledgeGraph instance, most_connected list, stats dict)
    built from whatever's currently in entities.json."""
    from core.graph import KnowledgeGraph
    import networkx as nx

    entities = load_entities()
    kg = KnowledgeGraph()
    kg.build(entities)

    n_nodes = kg.graph.number_of_nodes()
    n_edges = kg.graph.number_of_edges()
    avg_degree = round((2 * n_edges / n_nodes), 1) if n_nodes else 0

    communities = 0
    if n_nodes > 0:
        try:
            communities = len(list(nx.community.greedy_modularity_communities(kg.graph)))
        except Exception:
            communities = 0  # small/degenerate graphs can fail community detection

    top_entity = kg.most_connected(top_n=1)
    stats = {
        "nodes": n_nodes, "edges": n_edges, "avg_degree": avg_degree,
        "communities": communities,
        "top_entity": top_entity[0][0] if top_entity else "n/a",
    }
    return kg, kg.most_connected(top_n=top_n), stats


def get_trend(entity_name: str, window_days: int = 7) -> dict:
    from core import history_store
    return history_store.get_trend(entity_name, window_days=window_days)


def get_entity_history(entity_name: str) -> dict:
    from core import history_store
    return history_store.get_entity_history(entity_name)


def get_trending(top_n: int = 10, window_days: int = 7) -> list[dict]:
    from core import history_store
    return history_store.get_trending(top_n=top_n, window_days=window_days)


def get_new_entities(window_days: int = 1) -> list[str]:
    from core import history_store
    return history_store.get_new_entities(window_days=window_days)


def get_brief(hours: int = 24, watchlist: list[str] | None = None) -> dict:
    from core.brief_builder import build_brief
    return build_brief(cve_hours=hours, watchlist=watchlist or [])
