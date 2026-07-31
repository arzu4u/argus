"""
Service layer — the actual "Argus Core" from the diagram: fetch,
graph, alerts, brief, all as plain functions that return data. No
print()s, no argparse. cli.py and streamlit_app.py are both just
callers into this file — neither one contains business logic.

If a bug needs fixing or a rule changes, it changes once, here.
"""
from __future__ import annotations
import json
from pathlib import Path

ENTITIES_FILE = Path("data/entities.json")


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
    sources = [s for s in sources if s.kind == "web"]  # only web wired up so far

    all_entities = []
    for source in sources:
        log.append(f"Fetching: {source.name} ({source.url})")
        try:
            page = conn.collect(source.url)
        except Exception as e:
            log.append(f"  [!] Failed: {e}")
            continue
        entities = conn.extract_entities(page["text"], source=source.name)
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
    from connectors.cve_connector import CVEConnector
    return CVEConnector().collect(since_hours=hours)


def get_alerts(hours: int = 24, threshold: str = "HIGH", watchlist: list[str] | None = None) -> dict:
    """Returns {"alerts": [Alert, ...], "cves": [dict, ...], "log": [str, ...]}."""
    from core.alerts import check_cves, check_watchlist

    log = []
    try:
        cves = get_cves(hours)
    except Exception as e:
        log.append(f"[!] CVE fetch failed, continuing without it: {e}")
        cves = []
    alerts = check_cves(cves, threshold=threshold)

    watchlist = watchlist or []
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
