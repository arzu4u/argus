"""
Argus Dashboard — thin UI over core/service.py, same functions cli.py
calls. This is the minimal version: buttons that call the backend and
show results. Entity pages / interactive graph / timeline / investigation
mode are the next layer, once the graph underneath is worth building
that on top of (see HELP.md's known gaps).

Run with: streamlit run streamlit_app.py
"""
import re
import json
from urllib.parse import quote
import streamlit as st
from core import service
from core.history_store import describe_rise

st.set_page_config(page_title="Argus", page_icon="🛡", layout="wide")
st.title("🛡 Argus")
st.caption("Security Operations Intelligence — threat OSINT, CVEs, and prioritization for one analyst")

SEVERITY_STYLE = {
    "CRITICAL": ("🔴", "red"),
    "HIGH": ("🟠", "orange"),
    "MEDIUM": ("🟡", "blue"),
    "LOW": ("🟢", "green"),
    "UNKNOWN": ("⚪", "gray"),
}
SEVERITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")      # new CVEs often have no rating yet


def level_name(level: str) -> str:
    return "Not rated" if level == "UNKNOWN" else level.title()

# --- Session state setup ---
# active_panel + panel_data persist the current view and its fetched
# data across reruns. This matters because a click on a severity-filter
# button (nested inside a panel) triggers a rerun where the sidebar
# button's own click-state has already reset to False — without this,
# the whole panel (and the filter click that caused the rerun) would
# vanish. Re-fetching on every filter click would also mean hitting
# the network/API again just to change what's displayed, which is
# both slow and wasteful.
for key, default in [("active_panel", None), ("panel_data", {}),
                      ("cve_cache", {}), ("severity_filter", {}), ("selected_cve", None)]:
    if key not in st.session_state:
        st.session_state[key] = default


def cache_cves(cves: list[dict]) -> None:
    """Merge into the shared search cache, keyed by id. Prefers a
    record that already has a 'score' (CVEs/Alerts path) over a
    thinner one (Brief, which only carries id/severity/detail)."""
    for c in cves:
        existing = st.session_state.cve_cache.get(c["id"])
        if existing is None or (existing.get("score") is None and c.get("score") is not None):
            st.session_state.cve_cache[c["id"]] = c


def smart_match(query: str, *texts: str) -> bool:
    """
    Two modes:
    - If the query has real regex metacharacters (\\d, .*, [abc], etc.),
      try it as regex first — power users typing "CVE-2026-\\d+" get
      real regex.
    - Otherwise (the common case — someone just typing words), split on
      whitespace and require every token to appear SOMEWHERE in the
      combined text, in any order. This is what makes "cve 2026" match
      "CVE-2026-12394" (space vs dash no longer matters) and "kernel
      privilege escalation" match a description containing all three
      words in a different order — a single contiguous substring/regex
      match would require the exact phrase, which is why partial
      queries were returning nothing before.
    """
    combined = " ".join(t for t in texts if t)
    q = query.strip()
    if not q:
        return False

    if any(ch in q for ch in r"\.^$*+?{}[]|()"):
        try:
            pattern = re.compile(q, re.IGNORECASE)
            if pattern.search(combined):
                return True
        except re.error:
            pass  # not valid regex after all — fall through to token match

    tokens = [t for t in q.lower().split() if t]
    haystack = combined.lower()
    return all(t in haystack for t in tokens)


def external_search_links(query: str) -> None:
    """
    One "Analyze" button opening a popup with Google + copy-paste links
    for ChatGPT/Claude/Gemini — reversed from always-visible buttons
    per feedback that 4 repeated buttons per card was noisy. Google
    still gets a real prefilled one-click link; the others still don't
    support that natively (verified), so the popup gives a copyable
    prompt instead of a link that silently does nothing.
    """
    with st.popover("✨ Analyze"):
        st.caption("Google is a real one-click search. The others don't support "
                   "prefilled links — copy this prompt, then open one:")
        st.code(f"Explain {query} and its practical impact.", language=None)
        st.link_button("🌐 Google", f"https://www.google.com/search?q={quote(query)}", use_container_width=True)
        st.link_button("🤖 ChatGPT", "https://chatgpt.com/", use_container_width=True)
        st.link_button("✨ Claude", "https://claude.ai/new", use_container_width=True)
        st.link_button("💎 Gemini", "https://gemini.google.com/app", use_container_width=True)


def open_cve_button(cve_id: str, key: str) -> None:
    if st.button("🔍 Open Details", key=f"open_{key}_{cve_id}"):
        st.session_state.selected_cve = cve_id
        st.rerun()


def render_cve_detail() -> None:
    """
    The Priority 1 feature from feedback: clicking a CVE should open a
    real detail view, not dead-end. Pulls from the shared cve_cache
    (whatever richest record has been seen this session) rather than
    a fresh fetch, so it works instantly regardless of which panel the
    click came from.
    """
    cve_id = st.session_state.selected_cve
    cve = st.session_state.cve_cache.get(cve_id)

    with st.container(border=True):
        top = st.columns([5, 1])
        with top[0]:
            st.subheader(f"🛡 {cve_id}")
        with top[1]:
            if st.button("✕ Close", use_container_width=True):
                st.session_state.selected_cve = None
                st.rerun()

        if cve is None:
            st.warning("No cached data for this CVE in the current session — "
                       "open it from a panel that fetched it (CVEs, Alerts, or Priority Feed).")
            return

        icon, color = SEVERITY_STYLE.get(cve.get("severity", ""), ("⚪", "gray"))
        cols = st.columns(3)
        cols[0].markdown(f"**Severity:** {icon} :{color}[{cve.get('severity', 'UNKNOWN')}]")
        cols[1].markdown(f"**CVSS:** {cve.get('score', 'n/a')}")
        cols[2].markdown(f"**Published:** {cve.get('published', 'n/a')}")

        known = cve.get("exploited")
        if known:
            st.error(f"Attackers use this hole. On CISA's list since {known['added']}, to be fixed by {known['due'] or 'n/a'}."
                     + (" Used in ransomware attacks." if known["ransomware"] else ""))
            st.markdown(f"**What CISA asks for:** {known['action']}")
        if cve.get("epss") is not None:
            st.markdown(f"**Chance of exploitation in the next 30 days (EPSS):** {cve['epss']:.1%}")

        st.markdown("**Description**")
        st.write(cve.get("description") or cve.get("detail") or "n/a")

        if cve.get("affected_products"):
            st.markdown("**Affected products** (per NVD's own reported configurations — "
                         "not matched against your specific environment)")
            st.write(", ".join(cve["affected_products"]))

        if cve.get("cwe_ids"):
            from core.attack_mapping import get_attack_techniques
            st.markdown("**Weakness type & likely MITRE ATT&CK techniques**")
            mappings = get_attack_techniques(cve["cwe_ids"])
            for m in mappings:
                if m["techniques"]:
                    techniques_str = ", ".join(f"{tid} ({name})" for tid, name in m["techniques"])
                    st.markdown(f"- {m['cwe']} → {techniques_str}")
                else:
                    st.markdown(f"- {m['cwe']} → no mapping in our crosswalk yet")
            st.caption("Static CWE→ATT&CK crosswalk, not a classifier — a CWE that maps to "
                       "nothing above genuinely has no entry yet, not \"none exist.\"")

        st.markdown("**Who should investigate?**  \nYou — this is a single-analyst tool, "
                     "there's no team/ticket routing to speak of.")

        st.markdown("**References**")
        st.markdown(f"- [NVD](https://nvd.nist.gov/vuln/detail/{cve_id})")
        st.markdown(f"- [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id})")

        st.caption("Still not tracked, so not shown rather than guessed: whether YOU specifically "
                   "run the affected software (needs an asset inventory this tool doesn't have), "
                   "patch availability, and detection rules (Sigma/YARA). "
                   "See HELP.md known gaps.")

        st.markdown("**Search / Ask AI**")
        external_search_links(cve_id)


def severity_columns(items: list, get_severity, render_item, key: str) -> None:
    """Groups items into Critical/High/Medium/Low columns. Each header
    is a real button — click "High (90)" to narrow to a single wide
    list of just that severity, with a reset button. `key` scopes the
    filter so multiple panels don't clobber each other's selection."""
    buckets = {level: [] for level in SEVERITY_LEVELS}
    for item in items:
        sev = get_severity(item).upper()
        buckets[sev if sev in buckets else "UNKNOWN"].append(item)

    active = st.session_state.severity_filter.get(key)

    if active:
        icon, color = SEVERITY_STYLE[active]
        st.markdown(f"Showing {icon} :{color}[**{level_name(active)}**] only ({len(buckets[active])})")
        if st.button("← Show all severities", key=f"{key}_reset"):
            st.session_state.severity_filter[key] = None
            st.rerun()
        for item in buckets[active]:
            render_item(item)
        return

    cols = st.columns(len(SEVERITY_LEVELS))
    for col, level in zip(cols, SEVERITY_LEVELS):
        icon, color = SEVERITY_STYLE[level]
        with col:
            if st.button(f"{icon} {level_name(level)} ({len(buckets[level])})",
                         key=f"{key}_{level}", use_container_width=True):
                st.session_state.severity_filter[key] = level
                st.rerun()
            for item in buckets[level][:5]:
                render_item(item)
            if len(buckets[level]) > 5:
                st.caption(f"+ {len(buckets[level]) - 5} more — click {level_name(level)} above")


# --- Persistent search bar ---
search_query = st.text_input(
    "🔎 Search anything",
    placeholder="Samsung, CVE-2026-13423, APT29, Log4Shell...",
)
if search_query:
    entities = service.load_entities()
    entity_hits = [e for e in entities if smart_match(search_query, e["name"], e.get("context", ""))]
    cve_hits = [c for c in st.session_state.cve_cache.values()
                if smart_match(search_query, c["id"], c.get("description", ""))]

    st.subheader(f"Search results for '{search_query}'")
    if not entity_hits and not cve_hits:
        st.info("No matches. Entities come from data/entities.json (run Fetch). CVEs are cached "
                "as you use CVEs/Alerts/Brief this session.")
    if entity_hits:
        st.markdown(f"**Entities ({len(entity_hits)})**")
        for e in entity_hits[:20]:
            with st.container(border=True):
                st.markdown(f"**{e['name']}**  ·  {e['type']}  ·  from {e.get('source', 'unknown')}")
                if e.get("plain_english"):
                    st.write(e["plain_english"])
                elif e.get("context"):
                    st.caption(e["context"][:200])
                external_search_links(e["name"])
    if cve_hits:
        st.markdown(f"**CVEs ({len(cve_hits)})**")
        for c in cve_hits[:20]:
            with st.container(border=True):
                icon, color = SEVERITY_STYLE.get(c["severity"], ("⚪", "gray"))
                score_str = f"  (score: {c['score']})" if c.get("score") is not None else ""
                st.markdown(f"{icon} :{color}[**{c['severity']}**]  {c['id']}{score_str}")
                st.caption(c.get("description", c.get("detail", ""))[:250])
                open_cve_button(c["id"], key="search")
                external_search_links(c["id"])
    st.divider()

if st.session_state.selected_cve:
    render_cve_detail()
    st.divider()

with st.sidebar:
    st.header("Actions")
    do_fetch = st.button("📡 Fetch", use_container_width=True)
    do_graph = st.button("🌐 Build Graph", use_container_width=True)
    do_brief = st.button("📄 Daily Brief", use_container_width=True)
    do_alerts = st.button("🚨 Alerts", use_container_width=True)
    do_cves = st.button("🛡 CVEs", use_container_width=True)
    do_trending = st.button("📈 Trending", use_container_width=True)
    do_triage = st.button("⭐ Priority Feed", use_container_width=True)
    do_forecast = st.button("🔮 Forecast", use_container_width=True)

    st.divider()
    with st.expander("⚙ Settings", expanded=False):
        category = st.selectbox("Fetch category", ["all", "general", "security"])
        enrich = st.checkbox("Enrich (uses GEMINI_API_KEY, costs API calls)", value=False)
        enrich_limit = st.number_input("Enrich limit", min_value=1, max_value=20, value=5)
        hours = st.number_input("CVE lookback (hours)", min_value=1, max_value=168, value=24)
        threshold = st.selectbox("Alert threshold", ["LOW", "MEDIUM", "HIGH", "CRITICAL"], index=2)
        watchlist_input = st.text_input("Watchlist (comma-separated)", "")
    watchlist = [w.strip() for w in watchlist_input.split(",") if w.strip()]

# --- Sidebar clicks: fetch fresh data, set active panel, cache it ---
if do_fetch:
    st.session_state.active_panel = "fetch"
    with st.spinner("Fetching sources..."):
        cat = None if category == "all" else category
        st.session_state.panel_data["fetch"] = service.fetch_sources(
            category=cat, enrich=enrich, enrich_limit=enrich_limit)

if do_graph:
    st.session_state.active_panel = "graph"
    with st.spinner("Building graph..."):
        kg, most_connected, stats = service.get_graph(top_n=15)
        st.session_state.panel_data["graph"] = {"kg": kg, "most_connected": most_connected, "stats": stats}

if do_brief:
    st.session_state.active_panel = "brief"
    with st.spinner("Generating brief..."):
        brief = service.get_brief(hours=hours, watchlist=watchlist)
        cache_cves(brief["cve_alerts"])
        from core.renderers import to_markdown, to_html, to_pdf_bytes
        st.session_state.panel_data["brief"] = {
            "brief": brief,
            "markdown": to_markdown(brief),
            "html": to_html(brief),
            "json": json.dumps(brief, indent=2),
            "pdf": to_pdf_bytes(brief),
        }

if do_alerts:
    st.session_state.active_panel = "alerts"
    with st.spinner("Checking alerts..."):
        result = service.get_alerts(hours=hours, threshold=threshold, watchlist=watchlist)
        if result.get("cves"):
            cache_cves(result["cves"])
        st.session_state.panel_data["alerts"] = result

if do_cves:
    st.session_state.active_panel = "cves"
    with st.spinner("Fetching CVEs..."):
        try:
            cves = service.get_cves(hours=hours)
            cache_cves(cves)
            st.session_state.panel_data["cves"] = {"cves": cves, "error": None}
        except Exception as e:
            st.session_state.panel_data["cves"] = {"cves": None, "error": str(e)}

if do_trending:
    st.session_state.active_panel = "trending"
    with st.spinner("Checking history..."):
        st.session_state.panel_data["trending"] = {
            "trending": service.get_trending(top_n=10, window_days=7),
            "new_entities": service.get_new_entities(window_days=1),
        }

if do_forecast:
    st.session_state.active_panel = "forecast"
    st.session_state.panel_data.setdefault("forecast", {"ready": True})

if do_triage:
    st.session_state.active_panel = "triage"
    with st.spinner("Prioritizing..."):
        from core.triage import build_triage
        triage_result = build_triage(cve_hours=hours, watchlist=watchlist, top_n=3)
        cache_cves([c["raw"] for c in triage_result["investigate_cves"]])
        st.session_state.panel_data["triage"] = triage_result

# --- Render whichever panel is active, from cached data ---
panel = st.session_state.active_panel
data = st.session_state.panel_data.get(panel)

if panel == "fetch" and data:
    result = data
    if not any("Failed" in line or "[!]" in line for line in result["log"]):
        st.success("✔ Success  ·  ✔ Saved  ·  ✔ History Updated")
    else:
        st.warning("Fetch completed with some issues — see Admin log below.")
    with st.expander("⚙ Admin — pipeline log"):
        st.code("\n".join(result["log"]))

    if result["entities"]:
        from core.clustering import cluster_summary
        summary = cluster_summary(result["entities"])
        st.markdown("**By topic:**  " + "  ·  ".join(f"{topic} ({count})" for topic, count in summary))

    if result["enriched"]:
        st.subheader("Should I care?")
        for e in result["enriched"]:
            if e.get("grounded") is False or "enrichment_error" in e:
                st.warning(f"{e['name']}: not enough context, or enrichment failed "
                           f"({e.get('enrichment_error', 'insufficient context')})")
                continue
            importance = e.get("importance", "Unknown")
            color = {"Critical": "red", "High": "orange", "Medium": "blue", "Low": "green"}.get(importance, "gray")
            with st.container(border=True):
                st.markdown(f"### {e['name']}  :{color}[{importance}]")
                st.write(e.get("plain_english", ""))
                if e.get("reason"):
                    st.markdown("**Why:**")
                    for r in e["reason"]:
                        st.markdown(f"- {r}")
                if e.get("audience"):
                    st.markdown(f"**Who cares:** {', '.join(e['audience'])}")
                st.markdown(f"**Corroboration:** {e.get('corroboration', 'unknown')}")
                st.markdown(f"**Recommendation:** {e.get('recommended_action', 'n/a')}")
                external_search_links(e["name"])

elif panel == "graph" and data:
    kg, most_connected, stats = data["kg"], data["most_connected"], data["stats"]
    if kg.graph.number_of_nodes() == 0:
        st.warning("No entities on file yet — run Fetch first.")
    else:
        st.subheader("Graph Summary")
        cols = st.columns(5)
        cols[0].metric("Nodes", stats["nodes"])
        cols[1].metric("Edges", stats["edges"])
        cols[2].metric("Communities", stats["communities"])
        cols[3].metric("Top Entity", stats["top_entity"])
        cols[4].metric("Avg Degree", stats["avg_degree"])
        st.divider()
        st.markdown("**Most-connected entities** (hub-filtered — see HELP.md on graph limitations)")
        for name, degree in most_connected:
            st.markdown(f"- {name} ({degree} connections)")
        lookup = st.text_input("Look up neighbors of an entity")
        if lookup:
            neighbors = kg.neighbors(lookup)
            if neighbors:
                st.markdown(f"**Connected to '{lookup}':** {', '.join(neighbors)}")
            else:
                st.info("Not found in graph, or no connections.")

elif panel == "brief" and data:
    brief = data["brief"]

    st.markdown("**Today's Intelligence**")
    exp_cols = st.columns(4)
    exp_cols[0].download_button("⬇ PDF", data["pdf"], file_name="argus_brief.pdf",
                                  mime="application/pdf", use_container_width=True)
    exp_cols[1].download_button("⬇ HTML", data["html"], file_name="argus_brief.html",
                                  mime="text/html", use_container_width=True)
    exp_cols[2].download_button("⬇ Markdown", data["markdown"], file_name="argus_brief.md",
                                  mime="text/markdown", use_container_width=True)
    exp_cols[3].download_button("⬇ JSON", data["json"], file_name="argus_brief.json",
                                  mime="application/json", use_container_width=True)
    st.caption(f"Generated {brief['generated_at']}")
    st.divider()

    s = brief["summary"]
    cols = st.columns(4)
    for col, level, label in zip(cols, ("critical", "high", "medium", "low"),
                                  ("Critical", "High", "Medium", "Low")):
        col.metric(label, s[level])

    if brief["findings"]:
        st.subheader("Findings")
        st.caption("Entity detail pages aren't built yet — search/AI links below are the "
                   "current way to dig further into one.")
        for f in brief["findings"]:
            with st.expander(f"{f['entity']} — {f.get('importance', 'Unknown')}"):
                st.write(f.get("explanation", "n/a"))
                st.markdown(f"**Confidence:** {f.get('confidence', 0):.0%} (heuristic, not a probability)")
                st.markdown(f"**Sources:** {', '.join(f.get('sources', ['unknown']))}")
                st.markdown(f"**Action:** {f.get('recommended_action', 'n/a')}")
                external_search_links(f["entity"])

    for note in brief["notes"]:
        st.warning(note)

    if brief["exploited"]:
        st.subheader("Used by attackers now (CISA)")
        for x in brief["exploited"]:
            with st.expander(f"{x['id']}, added {x['added']}" + (", ransomware" if x["ransomware"] else "")):
                st.write(x["detail"])
                st.markdown(f"**Fix by:** {x['due'] or 'n/a'}")

    if brief["cve_alerts"]:
        st.subheader("CVE Alerts")

        def render_brief_cve(a):
            with st.container(border=True):
                st.markdown(f"**{a['id']}**")
                st.caption(a["detail"][:150])
                open_cve_button(a["id"], key="brief")

        severity_columns(brief["cve_alerts"], get_severity=lambda a: a["severity"],
                          render_item=render_brief_cve, key="brief_cves")

    if brief.get("graph_highlights"):
        st.subheader("Graph Highlights")
        for name, degree in brief["graph_highlights"]:
            st.markdown(f"- {name} ({degree} connections)")

    with st.expander("Raw JSON (source of truth)"):
        st.json(brief)

elif panel == "alerts" and data:
    result = data
    for line in result["log"]:
        st.info(line)
    if not result["alerts"]:
        st.success(f"No alerts at or above {threshold}.")
    else:
        def render_alert(a):
            with st.container(border=True):
                score_str = f" · CVSS {a.score}" if a.score is not None else ""
                st.markdown(f"**{a.subject}**{score_str}")
                st.caption(a.detail[:150])
                if a.kind != "watchlist_match":
                    open_cve_button(a.subject, key="alerts")
        severity_columns(result["alerts"], get_severity=lambda a: a.severity,
                          render_item=render_alert, key="alerts")

elif panel == "cves" and data:
    if data["error"]:
        st.error("CVE fetch failed.")
        with st.expander("Technical details"):
            st.code(data["error"])
    elif not data["cves"]:
        st.info(f"No CVEs published in the last {hours}h.")
    else:
        def render_cve(c):
            with st.container(border=True):
                score = "not rated yet" if c["score"] is None else f"score: {c['score']}"
                st.markdown(f"**{c['id']}**  ({score})" + ("  :red[used by attackers]" if c.get("exploited") else ""))
                st.caption(c["description"][:150])
                open_cve_button(c["id"], key="cves")
        severity_columns(data["cves"], get_severity=lambda c: c["severity"],
                          render_item=render_cve, key="cves")

elif panel == "triage" and data:
    st.subheader("⭐ Priority Feed — what should I care about right now")

    if data["cve_fetch_error"]:
        st.warning("CVE data unavailable right now — continuing without it.")
        with st.expander("Technical details"):
            st.code(data["cve_fetch_error"])
    for problem in (data["exploited_error"], data["history_error"]):
        if problem:
            st.warning(problem)

    n_investigate = len(data["investigate_cves"])
    n_ignore = data["deprioritized_cve_count"]
    st.markdown(f"**Investigate these {n_investigate}** — ignoring {n_ignore} lower-priority CVEs")
    for c in data["investigate_cves"]:
        with st.container(border=True):
            st.markdown(f"### {c['id']}  ·  priority {c['score']}")
            for r in c["reasons"]:
                st.markdown(f"- {r}")
            open_cve_button(c["id"], key="triage")
            external_search_links(c["id"])

    if data["new_entities"] or data["trending_entities"]:
        st.divider()
        cols = st.columns(2)
        with cols[0]:
            st.markdown("**New today**")
            for e in data["new_entities"]:
                st.markdown(f"- **{e['name']}**: {', '.join(e['reasons'])}")
        with cols[1]:
            st.markdown("**Rising**")
            for e in data["trending_entities"]:
                st.markdown(f"- **{e['name']}**: {', '.join(e['reasons'])}")

    st.divider()
    with st.expander("What this doesn't tell you yet (honestly)"):
        for gap in data["known_gaps"]:
            st.caption(f"• {gap}")

elif panel == "trending" and data:
    st.subheader("📈 What's changing")
    if data["new_entities"]:
        st.markdown(f"**New in the last 24h ({len(data['new_entities'])})**")
        st.write(", ".join(data["new_entities"][:30]))
    else:
        st.caption("Nothing new in the last 24h.")

    st.divider()
    if data["trending"]:
        st.markdown("**Rising (last 7 days vs. prior 7 days)**")
        for t in data["trending"]:
            with st.container(border=True):
                st.markdown(f"**{t['entity']}**  ·  {describe_rise(t)}")
                external_search_links(t["entity"])
    else:
        st.info("Not enough history yet — need 3+ fetches spread across time before a rising trend "
                 "can be computed. Run Fetch a few more times over the next few days.")

    st.divider()
    lookup = st.text_input("Look up one entity's full history")
    if lookup:
        history = service.get_entity_history(lookup)
        if not history.get("found"):
            st.info(f"No history for '{lookup}' yet.")
        else:
            st.markdown(f"**First seen:** {history['first_seen']}  ·  "
                         f"**Last seen:** {history['last_seen']}  ·  "
                         f"**Total mentions:** {history['total_mentions']}")
            if history["daily_counts"]:
                import pandas as pd
                df = pd.DataFrame(history["daily_counts"]).set_index("day")
                st.bar_chart(df)

elif panel == "forecast":
    from core.forecast import percent
    from core.match import mentions

    @st.cache_data(ttl=3600, show_spinner="Calculating...")
    def kev_forecast(days: int) -> dict:
        return service.get_forecast(days)

    st.subheader("🔮 How likely is it?")
    own_table = st.radio("Question", ["New exploited holes, by maker", "My own table"], horizontal=True) == "My own table"
    days = st.selectbox("Look ahead (days)", [7, 14, 30, 60, 90], index=2)
    forecast_result = None
    if own_table:
        st.caption("A CSV file. Either cases: `date, outcome` (yes / no / empty = please forecast), or events: `date, event`. "
                   "If wanted also `who`. Every other column of a table of cases is a fact.")
        table = st.file_uploader("Table", type="csv")
        target = st.text_input("With events: which event to forecast?")
        if table:
            try:
                forecast_result = service.get_forecast_from_table(table.getvalue().decode("utf-8-sig"), days, target or None)
                st.markdown(f"**Question:** {forecast_result['question']}")
            except UnicodeDecodeError:
                st.error("The file is not saved as UTF-8.")
            except ValueError as e:
                st.error(str(e))
    else:
        forecast_result = kev_forecast(days)
        st.markdown(f"Will CISA add a hole of this maker to its list of really exploited ones within **{days} days** after {forecast_result['as_of']}?")
        if forecast_result["list_problem"]:
            st.warning(forecast_result["list_problem"])

    if forecast_result:
        for w in forecast_result["warnings"]:
            st.warning(w)
        if not forecast_result["ok"]:
            st.info(forecast_result["problem"])
        else:
            shown = forecast_result["forecasts"]
            find = st.text_input("Only these (comma-separated)", ", ".join(watchlist))
            wanted = [w.strip() for w in find.split(",") if w.strip()]
            if wanted:
                shown = [f for f in shown if any(mentions(w, f["who"]) for w in wanted)]
                missing = [w for w in wanted if not any(mentions(w, f["who"]) for f in shown)]
                if missing:
                    st.caption("No history here, so no forecast: " + ", ".join(missing))
            st.dataframe([{
                "Who": f["who"], "Chance": percent(f["p"]), "Until": f["until"],
                "Happened before": f"{f['own']['happened']} of {f['own']['cases']} periods" if f["own"]["cases"] else "no history",
                "Forecasts like this came true": f"{f['band']['happened']} of {f['band']['cases']}" if f["band"] else "never tested",
                "Why": "; ".join(f"{r['fact']} = {r['value']} {r['effect']} it" for r in f["reasons"]) or "its own history",
            } for f in shown[:None if wanted else 25]], use_container_width=True, hide_index=True)
            st.caption(f"On average: {percent(forecast_result['average'])}. A chance is not a promise: of ten forecasts with 30%, about three should come true.")

            test = forecast_result["test"]
            better = test["better"][test["method"]]
            with st.expander("Can I trust it? Test on the past", expanded=True):
                st.markdown(f"{test['cases']} forecasts from {test['since']} to {test['until']}, each made only with what was known on that day. "
                            + (f"The error is **{better:.0%} smaller** than when everyone gets the average." if test["method"] != "average"
                               else "**Nothing was clearly better than the average.**"))
                st.dataframe([{"It said": f"{b['from']:.0%} to {b['to']:.0%}", "Cases": b["cases"], "It happened": b["happened"],
                               "In percent": f"{b['happened'] / b['cases']:.0%}"} for b in test["bands"]], hide_index=True)
            log = forecast_result.get("log")
            if log:
                st.caption(f"Logbook: {log['written']} forecasts from {log['days']} days written down, {log['judged']} judged. "
                           + (f"Expected {log['expected']:.0f}, happened {log['happened']}." if log["judged"]
                              else f"The first result is known after {log['next']}." if log["next"] else ""))

if panel is None and not search_query:
    st.subheader("Today")
    if st.button("☀️ Show me today's story", type="primary"):
        with st.spinner("Building today's summary..."):
            from core.triage import build_triage
            today = build_triage(cve_hours=24, watchlist=watchlist, top_n=3)
            cache_cves([c["raw"] for c in today["investigate_cves"]])
            kg, most_connected, graph_stats = service.get_graph(top_n=1)
            st.session_state.panel_data["today"] = {"triage": today, "graph_stats": graph_stats,
                                                       "most_connected": most_connected}
            st.session_state.active_panel = "today"
            st.rerun()
    else:
        st.caption("Pick an action from the sidebar, or search above, to explore in more depth.")

elif panel == "today" and data:
    triage = data["triage"]
    n = len(triage["investigate_cves"])
    st.markdown(f"**{n} thing{'s' if n != 1 else ''} worth your attention today:**")
    for c in triage["investigate_cves"]:
        with st.container(border=True):
            st.markdown(f"**{c['id']}**  ·  priority {c['score']}")
            st.caption(" · ".join(c["reasons"]))
            open_cve_button(c["id"], key="today")

    st.divider()
    cols = st.columns(3)
    cols[0].metric("New entities today", len(triage.get("new_entities", [])))
    cols[1].metric("Graph nodes", data["graph_stats"]["nodes"])
    top_entity = data["most_connected"][0][0] if data["most_connected"] else "n/a"
    cols[2].metric("Most-discussed entity", top_entity)

    st.caption("This is a real summary of what's in Argus right now — not a forecast, and not "
               "claiming to know about campaigns Argus hasn't actually fetched.")
