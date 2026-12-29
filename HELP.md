# Argus — Help

## Setup (one time)
```bash
cd argus
python3 -m venv venv && source venv/bin/activate
pip install pydantic pyyaml requests beautifulsoup4 networkx langgraph chromadb reportlab streamlit pandas
```

## Commands

Run `python3 cli.py --help` any time to see this list from the terminal.

Prefer a browser UI? Run `streamlit run streamlit_app.py` instead — see
"Dashboard" below. Both call the exact same backend
(`core/service.py`), so nothing here is CLI-only.

### `fetch` — pull general/OSINT web sources and extract entities
```bash
python3 cli.py fetch                            # all "web" kind sources in sources.yaml
python3 cli.py fetch --category general          # just the general/news ones
python3 cli.py fetch --enrich                    # also assess top 5 terms: should I care, and why
python3 cli.py fetch --enrich --enrich-limit 10  # assess up to 10 terms instead
```
Extracts domains and notable term phrases from each page (lightweight
regex-based extraction, no heavy NLP model — deliberate given your
hardware) and saves them to `data/entities.json`.

`--enrich` requires `GEMINI_API_KEY` set in your environment — Google's
free tier, no credit card required (get one at
https://aistudio.google.com/apikey). It picks the most-frequently-seen
`Term`-type entities and asks the model to assess **whether you should
care**, not just define the term — category, importance
(Critical/High/Medium/Low using fixed definitions, not the model's own
scale), reasons, who's affected, and a recommended action. All grounded
strictly in the source context it was found in; `"not specified in
source"` instead of a guess when the text doesn't say enough.

Two fields are computed from real data, not asked of the model:
`mention_count` / `corroboration` — how many independent sources
mentioned it this run. A model-generated numeric "confidence" would
be a plausible-looking guess, not a real statistic, so this is the
actual signal instead.

`trend` (rising/stable/falling) is intentionally NOT implemented yet —
it needs history across multiple fetch runs, which doesn't exist until
persistent storage is added (see below). It's included as an honest
placeholder string, not a guessed value.

Prints a readable summary after fetching:
```
Vo1d  ★★★★☆  [High]
  Should I care? YES
    - Large Android botnet
    - Active campaign
  Who cares: Home users, Android TV vendors
  Corroboration: 2 independent sources (seen 2x this run)
  Action: Check for Android TV devices on the network.
```

### `graph` — build and query the knowledge graph from fetched entities
```bash
python3 cli.py graph --top 10
python3 cli.py graph --neighbors "kernel.org"
```
Reads `data/entities.json` (run `fetch` first), builds the co-occurrence
graph, and shows the most-connected entities or what's linked to a
specific one.

### `triage` — what should I care about today
```bash
python3 cli.py triage
python3 cli.py triage --watchlist "Fortinet,Ivanti" --top 5
```
Answers "what should I care about today" instead of dumping everything.
Ranks CVEs and entities by signals Argus genuinely has — CVSS severity/
score, watchlist matches, source corroboration, new/rising entities
from the history store — and gives real reasons per item, not a vibe.

**Not claimed:** whether a new hole resembles a past incident. Argus has no method for that yet and says so,
rather than letting a model guess. Which holes attackers really use is known: it comes from CISA's KEV list
(`python3 cli.py exploited`) and from EPSS.

### `trending` — what's new or rising, from persisted fetch history
```bash
python3 cli.py trending                     # top 10 rising entities, 7-day window
python3 cli.py trending --new                # only genuinely new entities (first seen in window)
python3 cli.py trending --entity Vo1d        # full history for one entity
python3 cli.py trending --window 14 --top 5  # custom comparison window
```
This is the first command backed by real persistent history
(`data/history.db`) instead of a single overwritten snapshot. Every
`fetch` run now appends observations rather than replacing them, which
is what makes "what's increasing," "what's new today," and per-entity
timelines answerable — none of that exists from one snapshot alone,
no matter how good the enrichment or graph on top of it is.

**Needs multiple fetch runs spread across real time to say anything
useful.** Run `fetch` once today and once tomorrow (or a few times
over a few days) before expecting `trending` to show real signal —
a single run has no "before" to compare against.

Known limitation: entity matching is exact-name (case-insensitive),
not resolution — "Microsoft" and "MSFT" are tracked as separate
entities. That's a harder, separate problem this doesn't solve.

### `cves` — fetch recent CVEs from NVD
```bash
python3 cli.py cves --hours 24
python3 cli.py cves --hours 48 --json     # raw JSON output
```
Shows severity, CVSS score, and a truncated description for each CVE
published in the given window.

### `alerts` — check for high-severity CVEs and watchlist hits
```bash
python3 cli.py alerts --threshold HIGH
python3 cli.py alerts --threshold CRITICAL --hours 12
python3 cli.py alerts --watchlist "Fortinet,Ivanti,Citrix"
```
Only prints something if a CVE meets or exceeds `--threshold`, or an
entity name in `--watchlist` was seen. Nothing printed = nothing to
worry about.

`--watchlist` matches against `data/entities.json` — run `fetch` first
or it'll tell you there's nothing to match against yet.

### `brief` — generate the combined daily brief
```bash
python3 cli.py fetch --enrich                              # get enriched entities first
python3 cli.py brief --format markdown                      # human-readable, default
python3 cli.py brief --format json                          # canonical data — for APIs, SIEM, other tools
python3 cli.py brief --format html --output brief.html      # open in a browser
python3 cli.py brief --format pdf --output brief.pdf        # share with someone who wants a PDF
python3 cli.py brief --watchlist "Fortinet,Ivanti"
```
JSON is the source of truth (`core/brief_builder.py`) — markdown, HTML,
and PDF (`core/renderers.py`) are presentation layers over that exact
same structure, not separate logic. If a fact or number changes, it
changes once, in the JSON builder, and every format picks it up
automatically.

`--format json` is what you'd feed to another tool, script, SIEM, or
the future CortexOS integration. `markdown`/`html`/`pdf` are for a
person to actually read — executive summary, findings grouped by
Critical/High/Medium/Low, corroboration, recommended action.

Each finding's `confidence` is a computed heuristic (source count +
configured source reliability weight from `sources.yaml`) — not a
statistical probability, and not something asked of the model. Every
rendered format says so explicitly, so nobody mistakes it for more
precise than it is.

## Dashboard
```bash
streamlit run streamlit_app.py
```
Opens a browser UI with the same actions as the CLI — Fetch, Build
Graph, Daily Brief, Alerts, CVEs — plus settings (category, enrich,
watchlist, threshold) as sidebar controls instead of flags.

Deliberately the minimal version: buttons that call `core/service.py`
and show the result. No duplicated logic — `cli.py` and
`streamlit_app.py` are both thin callers into the same service layer;
a fix or rule change there applies to both automatically.

Not yet built: entity detail pages, an interactive clickable graph, a
timeline view, a unified "investigate this" search page, watchlist
management UI. Those depend on the graph being semantic (typed
relationships) rather than co-occurrence-based — building an
investigation UI on top of a still-shallow graph would mean redoing
it once the graph actually improves.

## What's fully working right now
- `fetch` — real web fetching + entity extraction (domains, notable terms).
- `graph` — real co-occurrence graph over fetched entities.
- `cves` / `alerts` — real data, hits the live NVD API.
- `brief` — combines all of the above into one output.

## What's stubbed / not yet wired

**Graph co-occurrence is now proximity-windowed, not whole-document**
(fixed — previously every entity in a source was connected to every
other entity, producing graphs with ~70% of all possible edges
present; `core/graph.py`'s `build()` now only connects entities within
~400 characters of each other in the source text). Real sentence/
paragraph boundaries would be more precise still — this is a
character-distance approximation, not true NLP sentence splitting.

**Topic clustering** (`core/clustering.py`) is keyword-based, not a
classifier — an entity with no keyword match honestly lands in
"Other" rather than being forced into a wrong category.
- **RSS connector** — `sources.yaml` has an `rss` kind but only `web`
  is wired into `fetch` right now. Add an RSS parser (feedparser) and
  route `kind: rss` sources to it the same way `web` sources go to
  `WebConnector`.
- **Entity extraction is regex-based, not real NER** — good enough for
  domains and notable capitalized terms, but it'll miss subtler entities
  (people, organizations without capital-letter cues) that a proper NLP
  model would catch. Deliberate tradeoff for your hardware — upgrade
  only if you get more RAM/a faster disk and it's worth the cost.
- **Persistent storage** — `data/entities.json` gets overwritten on
  every `fetch` run. No history between runs. Add a `storage/` module
  (SQLite) if you want to accumulate over time instead of a snapshot.
- **`agents/threat_brief_agent.py`'s LLM reasoning step** — the brief
  composes a template from graph + alerts, it doesn't yet call an LLM
  to reason over them narratively. Fine as a v1.

## Quick troubleshooting
- `ModuleNotFoundError` → you're not inside the activated venv, or forgot
  `pip install` for that dependency.
- `cves` command returns nothing → NVD's public API is rate-limited
  without an API key; try a longer `--hours` window or wait a minute
  and retry.
- `ImportError` on `langgraph` in `brief` → check `pip show langgraph`
  installed correctly; some older pip versions need `pip install -U pip` first.

---

## Forecast: how likely is it?

```bash
python3 cli.py forecast                                  # new exploited holes in the next 30 days, by maker
python3 cli.py forecast --who "Fortinet,Cisco" --days 90
python3 cli.py forecast --file cases.csv                 # your own table
python3 cli.py forecast --file events.csv --target shutdown --days 30
```

In the page: button **Forecast**. It costs nothing, needs no key and no AI.

**Your own table, kind 1: cases.** One line for each case. An empty outcome means "please forecast this one".
`who` and `known_on` (the day the outcome was known, else date + days) may be left out. All other columns are facts.

```
date,who,strike_called,fuel_price,outcome
2024-03-01,Pune,yes,104,no
2024-03-02,Nagpur,no,,yes
2026-12-29,Pune,yes,110,
```

**Kind 2: events.** One line for each thing that happened; the question is given with `--target`.
If the list is complete up to a later day than its last event, say so with `--as-of`.

```
date,who,event
2024-03-01,Pune,strike
2024-03-09,Pune,shutdown
```

What to know:

* Empty is "not known", never "no".
* Write only facts that were known on that date. A fact added later gives the answer away; the test then looks far too good.
* At least 20 times yes and 20 times no are needed, and more to test it. With less, no number is given.
* Rare events with few cases (a war, a crash) cannot be forecast this way. No method can learn them from five examples.
* Three methods compete on the past: the average, the own past, all facts. A complicated one is used only when it is clearly better.
* A fact that raises the chance is a sign, not a cause.
* Every forecast about makers is written into `data/forecasts.db`, at most once a week, and judged when its time is over.

Limits of the question about makers: it covers only makers already on CISA's list, it says nothing about which product or how bad,
and "added to the list" is the day CISA wrote it down, not the day of the attack. Makers with many products come up more often.
