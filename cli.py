#!/usr/bin/env python3
"""
Argus CLI — thin wrapper over core/service.py. All actual logic lives
in the service layer so the Streamlit dashboard (streamlit_app.py) can
call the exact same functions with no duplicated code.

Run `python3 cli.py --help` for full usage, or `python3 cli.py <command> --help`
for help on a specific command.
"""
import argparse
import json
from pathlib import Path

from core import service
from core.history_store import describe_rise

STARS = {"Critical": "★★★★★", "High": "★★★★☆", "Medium": "★★★☆☆", "Low": "★★☆☆☆"}


def _print_should_i_care(enriched: list[dict]) -> None:
    print()
    for e in enriched:
        if e.get("grounded") is False or "enrichment_error" in e:
            print(f"{e['name']}: (not enough context to assess, or enrichment failed)")
            continue
        importance = e.get("importance", "Unknown")
        stars = STARS.get(importance, "?????")
        care = "YES" if importance in ("Critical", "High") else "maybe" if importance == "Medium" else "low priority"

        print(f"{e['name']}  {stars}  [{importance}]")
        print(f"  Should I care? {care}")
        for r in e.get("reason", []):
            print(f"    - {r}")
        if e.get("audience"):
            print(f"  Who cares: {', '.join(e['audience'])}")
        print(f"  Corroboration: {e.get('corroboration', 'unknown')} "
              f"(seen {e.get('mention_count', 1)}x this run)")
        print(f"  Action: {e.get('recommended_action', 'n/a')}")
        print()


def _resolve_output(user_path: str | None, default_name: str) -> str:
    path = Path(user_path) if user_path else Path(default_name)
    if path.parent == Path("."):
        path = Path(__file__).resolve().parent / "data" / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def cmd_fetch(args):
    result = service.fetch_sources(category=args.category, enrich=args.enrich,
                                    enrich_limit=args.enrich_limit)
    for line in result["log"]:
        print(line)
    if result["enriched"]:
        _print_should_i_care(result["enriched"])


def cmd_cves(args):
    try:
        cves = service.get_cves(hours=args.hours)
    except Exception as e:
        print(f"[!] CVE fetch failed: {e}")
        return
    if args.json:
        print(json.dumps(cves, indent=2))
        return
    cves.sort(key=lambda c: (c.get("exploited") is None, -(c["score"] or 0)))
    if not cves:
        print(f"No CVEs published in the last {args.hours}h.")
        return
    for c in cves:
        score = "none yet" if c["score"] is None else c["score"]
        print(f"[{c['severity']:>8}] {c['id']}  score={score}" + ("  USED BY ATTACKERS" if c.get("exploited") else ""))
        print(f"           {c['description'][:100]}")


def cmd_alerts(args):
    watchlist = [w.strip() for w in args.watchlist.split(",")] if args.watchlist else []
    result = service.get_alerts(hours=args.hours, threshold=args.threshold, watchlist=watchlist)
    for line in result["log"]:
        print(line)
    if not result["alerts"]:
        print(f"No alerts at or above {args.threshold}.")
        return
    for a in result["alerts"]:
        print(f"[{a.severity:>8}] {a.kind}: {a.subject}")
        print(f"           {a.detail}")


def cmd_brief(args):
    entities = service.load_entities()
    if not entities:
        print("(no entities on file — run `cli.py fetch --enrich` first for a fuller brief)\n")

    watchlist = [w.strip() for w in args.watchlist.split(",")] if args.watchlist else []
    brief = service.get_brief(hours=args.hours, watchlist=watchlist)

    if args.format == "json":
        output = json.dumps(brief, indent=2)
        if args.output:
            out_path = _resolve_output(args.output, "brief.json")
            Path(out_path).write_text(output)
            print(f"Saved: {out_path}")
        else:
            print(output)
        return

    if args.format == "markdown":
        from core.renderers import to_markdown
        output = to_markdown(brief)
        if args.output:
            out_path = _resolve_output(args.output, "brief.md")
            Path(out_path).write_text(output)
            print(f"Saved: {out_path}")
        else:
            print(output)
        return

    if args.format == "html":
        from core.renderers import to_html
        output = to_html(brief)
        out_path = _resolve_output(args.output, "brief.html")
        Path(out_path).write_text(output)
        print(f"Saved: {out_path}")
        return

    if args.format == "pdf":
        from core.renderers import to_pdf
        out_path = _resolve_output(args.output, "brief.pdf")
        service_out = to_pdf(brief, out_path)
        print(f"Saved: {service_out}")
        return


def cmd_graph(args):
    kg, most_connected, stats = service.get_graph(top_n=args.top)
    if kg.graph.number_of_nodes() == 0:
        print("No entities on file. Run `cli.py fetch` first.")
        return

    print(f"Graph built: {stats['nodes']} nodes, {stats['edges']} edges, "
          f"{stats['communities']} communities, avg degree {stats['avg_degree']}\n")
    print("Most-connected entities:")
    for name, degree in most_connected:
        print(f"  {name} ({degree} connections)")

    if args.neighbors:
        print(f"\nNeighbors of '{args.neighbors}':")
        neighbors = kg.neighbors(args.neighbors)
        if not neighbors:
            print("  (not found in graph, or no connections)")
        for n in neighbors:
            print(f"  - {n}")


def cmd_trending(args):
    if args.entity:
        history = service.get_entity_history(args.entity)
        if not history.get("found"):
            print(f"No history for '{args.entity}' yet — it hasn't been observed in any fetch run.")
            return
        print(f"{args.entity}")
        print(f"  First seen: {history['first_seen']}")
        print(f"  Last seen:  {history['last_seen']}")
        print(f"  Total mentions: {history['total_mentions']}")
        print("  Daily counts:")
        for d in history["daily_counts"]:
            print(f"    {d['day']}: {d['count']}")
        trend = service.get_trend(args.entity, window_days=args.window)
        print(f"  Trend ({args.window}d window): {trend['trend']}", end="")
        if trend.get("ratio") is not None:
            print(f" (ratio {trend['ratio']}x — {trend['recent_count']} recent vs {trend['older_count']} prior)")
        else:
            print()
        return

    if args.new:
        new_entities = service.get_new_entities(window_days=args.window)
        if not new_entities:
            print(f"No new entities in the last {args.window} day(s).")
            return
        print(f"New entities in the last {args.window} day(s):")
        for name in new_entities:
            print(f"  - {name}")
        return

    trending = service.get_trending(top_n=args.top, window_days=args.window)
    if not trending:
        print(f"No rising entities found over a {args.window}-day window "
              f"(needs multiple fetch runs across time to compute — run fetch a few times over a few days).")
        return
    print(f"Top {len(trending)} rising entities (last {args.window} days vs prior {args.window} days):")
    for t in trending:
        print(f"  {t['entity']}: {describe_rise(t)}")


def cmd_exploited(args):
    result = service.get_exploited(days=args.days)
    if result["problem"]:
        print(f"[!] {result['problem']}\n")
    print(f"Added to CISA's list of exploited holes in the last {args.days} days: {len(result['cves'])}\n")
    for c in result["cves"]:
        e = c["exploited"]
        print(f"{c['id']}  {e['product']}" + ("  RANSOMWARE" if e["ransomware"] else ""))
        print(f"    added {e['added']}, fix by {e['due']}" + (f", EPSS {c['epss']:.0%}" if c["epss"] is not None else ""))
        print(f"    {e['description'][:220]}\n")


def _print_test(result: dict) -> None:
    from core.forecast import percent
    test = result["test"]
    print(f"Test on the past ({test['since']} to {test['until']}): {test['cases']} forecasts, it happened {test['happened']} times.")
    print(f"  Method used: {test['method']}. Its error is {abs(test['better'][test['method']]):.0%} smaller than when everyone gets the average."
          if test["method"] != "average" else "  Method used: the average. Nothing else was clearly better.")
    for name, better in test["better"].items():
        if name != "average":
            print(f"    {name:<9} {abs(better):.1%} {'smaller' if better >= 0 else 'LARGER'} error than the average")
    print("  When it said:      it happened:")
    for b in test["bands"]:
        print(f"    {b['from']:>4.0%} to {b['to']:>4.0%}     {b['happened']} of {b['cases']} times ({b['happened'] / b['cases']:.0%})")


def cmd_forecast(args):
    from core.forecast import percent
    from core.match import mentions
    try:
        if args.file:
            result = service.get_forecast_from_table(Path(args.file).read_text(encoding="utf-8-sig"), args.days, args.target, args.as_of)
            print(f"Question: {result['question']}\n")
        else:
            result = service.get_forecast(args.days)
            print(f"Will CISA add a hole of this maker to its list of really exploited ones within {args.days} days after {result['as_of']}?\n")
            if result["list_problem"]:
                print(f"[!] {result['list_problem']}\n")
    except (ValueError, OSError) as e:
        raise SystemExit(f"[!] {e}")
    for w in result["warnings"]:
        print(f"[!] {w}\n")
    if not result["ok"]:
        print(result["problem"])
        return
    shown = result["forecasts"]
    wanted = [m.strip() for m in args.who.split(",") if m.strip()]
    if wanted:
        shown = [f for f in shown if any(mentions(m, f["who"]) for m in wanted)]
        for m in wanted:
            if not any(mentions(m, f["who"]) for f in shown):
                print(f"{m}: no history here, so no forecast.")
    for f in shown[:None if wanted else args.top]:
        own = f"happened in {f['own']['happened']} of {f['own']['cases']} earlier periods" if f["own"]["cases"] else "no history of its own"
        print(f"{percent(f['p']):>9}  {f['who']}  (until {f['until']}; {own})")
        for r in f["reasons"]:
            print(f"             {r['effect']} it: {r['fact']} = {r['value']}")
    print(f"\nOn average: {percent(result['average'])}\n")
    _print_test(result)
    log = result.get("log")
    if log:
        print(f"\nLogbook: {log['written']} forecasts from {log['days']} days written down, {log['judged']} judged.")
        if log["judged"]:
            print(f"  Expected {log['expected']:.0f}, happened {log['happened']}."
                  + (f" Error {abs(log['better']):.0%} {'smaller' if log['better'] >= 0 else 'LARGER'} than the average." if log["better"] is not None else ""))
        elif log["next"]:
            print(f"  The first result is known after {log['next']}.")


def cmd_triage(args):
    from core.triage import build_triage
    watchlist = [w.strip() for w in args.watchlist.split(",")] if args.watchlist else []
    result = build_triage(cve_hours=args.hours, watchlist=watchlist, top_n=args.top)

    if result["cve_fetch_error"]:
        print(f"[!] CVE fetch failed, continuing without it: {result['cve_fetch_error']}\n")
    for problem in (result["exploited_error"], result["history_error"]):
        if problem:
            print(f"[!] {problem}\n")

    print(f"Investigate these {len(result['investigate_cves'])} "
          f"(ignoring {result['deprioritized_cve_count']} lower-priority):\n")
    for c in result["investigate_cves"]:
        print(f"  {c['id']}  (priority score: {c['score']})")
        for r in c["reasons"]:
            print(f"    - {r}")
        print()

    if result["new_entities"]:
        print("New entities worth a look:")
        for e in result["new_entities"]:
            print(f"  {e['name']}: {', '.join(e['reasons'])}")
        print()

    if result["trending_entities"]:
        print("Rising entities:")
        for e in result["trending_entities"]:
            print(f"  {e['name']}: {', '.join(e['reasons'])}")
        print()

    print("Known gaps (not fabricated, just not tracked yet):")
    for gap in result["known_gaps"]:
        print(f"  - {gap}")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus — security operations intelligence: threat OSINT, CVEs, prioritization.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="Fetch general/OSINT web sources and extract entities")
    p_fetch.add_argument("--category", choices=["general", "security"], default=None,
                          help="Only fetch sources in this category (default: all)")
    p_fetch.add_argument("--enrich", action="store_true",
                          help="Assess the top extracted terms (should I care, and why) via LLM, grounded in source context")
    p_fetch.add_argument("--enrich-limit", type=int, default=5,
                          help="Max number of terms to enrich, ranked by frequency (default: 5, costs 1 API call each)")
    p_fetch.set_defaults(func=cmd_fetch)

    p_graph = sub.add_parser("graph", help="Build and query the knowledge graph from fetched entities")
    p_graph.add_argument("--top", type=int, default=10, help="Show top N most-connected entities")
    p_graph.add_argument("--neighbors", default=None, help="Show what's connected to this entity name")
    p_graph.set_defaults(func=cmd_graph)

    p_cves = sub.add_parser("cves", help="Fetch recent CVEs from NVD")
    p_cves.add_argument("--hours", type=int, default=24, help="Look back this many hours (default: 24)")
    p_cves.add_argument("--json", action="store_true", help="Output raw JSON instead of formatted text")
    p_cves.set_defaults(func=cmd_cves)

    p_alerts = sub.add_parser("alerts", help="Check for CVE + watchlist alerts")
    p_alerts.add_argument("--hours", type=int, default=24, help="CVE lookback window (default: 24)")
    p_alerts.add_argument("--threshold", default="HIGH", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                           help="Minimum CVE severity to alert on (default: HIGH)")
    p_alerts.add_argument("--watchlist", default="",
                           help="Comma-separated terms to watch for, e.g. 'Fortinet,Ivanti'")
    p_alerts.set_defaults(func=cmd_alerts)

    p_brief = sub.add_parser("brief", help="Generate the daily brief (graph + alerts)")
    p_brief.add_argument("--hours", type=int, default=24, help="CVE lookback window (default: 24)")
    p_brief.add_argument("--watchlist", default="", help="Comma-separated terms to watch for")
    p_brief.add_argument("--format", choices=["json", "markdown", "html", "pdf"], default="markdown",
                          help="Output format (default: markdown)")
    p_brief.add_argument("--output", default=None,
                          help="File path to save to (json/markdown print to stdout if omitted; html/pdf always save)")
    p_brief.set_defaults(func=cmd_brief)

    p_trending = sub.add_parser("trending", help="What's new or rising, from persisted fetch history")
    p_trending.add_argument("--top", type=int, default=10, help="Show top N rising entities (default: 10)")
    p_trending.add_argument("--window", type=int, default=7, help="Comparison window in days (default: 7)")
    p_trending.add_argument("--new", action="store_true", help="Show only genuinely new entities, not a rising ranking")
    p_trending.add_argument("--entity", default=None, help="Show full history for one specific entity by name")
    p_trending.set_defaults(func=cmd_trending)

    p_exploited = sub.add_parser("exploited", help="Holes that attackers really use, newest first (CISA KEV)")
    p_exploited.add_argument("--days", type=int, default=7, help="Look back this many days (default: 7)")
    p_exploited.set_defaults(func=cmd_exploited)

    p_forecast = sub.add_parser("forecast", help="How likely is it: new exploited holes by maker, or a question from your own table")
    p_forecast.add_argument("--days", type=int, default=30, help="Look ahead this many days (default: 30)")
    p_forecast.add_argument("--who", default="", help="Only these, e.g. 'Fortinet,Cisco'")
    p_forecast.add_argument("--top", type=int, default=15, help="Show the likeliest N (default: 15)")
    p_forecast.add_argument("--file", default=None, help="Your own table (CSV), see HELP.md")
    p_forecast.add_argument("--target", default=None, help="With a table of events: which event to forecast")
    p_forecast.add_argument("--as-of", default=None, help="With a table of events: the day up to which it is complete, e.g. 2026-12-29")
    p_forecast.set_defaults(func=cmd_forecast)

    p_triage = sub.add_parser("triage", help="Morning triage: what should I care about today")
    p_triage.add_argument("--hours", type=int, default=24, help="CVE lookback window (default: 24)")
    p_triage.add_argument("--top", type=int, default=3, help="How many to surface per category (default: 3)")
    p_triage.add_argument("--watchlist", default="", help="Comma-separated terms to weight higher")
    p_triage.set_defaults(func=cmd_triage)

    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
