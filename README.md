# Argus

**Lightweight Security Operations Intelligence for Analysts**

Argus is a lightweight security intelligence platform that collects threat intelligence, correlates security information, prioritizes what matters, and generates actionable daily briefs—all on modest hardware.

Instead of overwhelming you with hundreds of headlines and CVEs, Argus is designed to answer a simpler question:

> **"What deserves my attention today, and why?"**

Named after **Argus Panoptes**, the many-eyed watcher of Greek mythology.

---

## Why Argus?

Enterprise SIEM and XDR platforms excel at monitoring large infrastructures, but they often require significant resources, licensing, and operational overhead.

On the other end of the spectrum, RSS readers and CVE feeds provide information but leave the analyst to manually determine what matters.

Argus explores a different design point:

* Lightweight enough to run on commodity hardware.
* Opinionated enough to prioritize instead of simply listing data.
* Transparent enough to explain every recommendation.
* Honest enough to admit when evidence is insufficient.

Rather than replacing existing security tools, Argus acts as an intelligence layer that helps analysts quickly identify what deserves investigation.

---

# Features

### Threat Intelligence Collection

* Collects CVEs from NVD.
* Collects security-focused intelligence from sources such as:

  * CISA
  * Krebs on Security
* Configurable sources through YAML.

---

### Entity Extraction

Extracts organizations, products, malware families, CVEs, IPs and other security entities using a lightweight regex-based pipeline designed for low-resource systems.

HTML is cleaned before extraction to avoid navigation menus, footers and unrelated page content.

---

### Knowledge Graph

Builds an entity relationship graph using proximity-based co-occurrence instead of document-wide matching, producing more meaningful relationships between security concepts.

---

### Exploited Holes

`python3 cli.py exploited` shows the holes that attackers really use, from CISA's KEV list, newest first. They are often
older CVEs, which a look at new CVEs never shows. In the priority feed they come before every CVSS rating. The chance of
exploitation (EPSS, by FIRST) is shown as well. Neither needs a key. If CISA's website refuses, its copy on GitHub is used,
and after that the last copy on this computer, with a note.

---

### Forecast

`python3 cli.py forecast` says how likely it is that a maker gets a new exploited hole in the next 30 days, from CISA's list.
With `--file` it answers a yes/no question from your own table. It learns only from what was known on each day, shows its test on
the past, refuses when there is too little data, and writes its forecasts down to check them later. No AI, no key.

---

### Historical Intelligence

Every fetch is stored in SQLite instead of replacing previous results.

This enables:

* Trending entities
* Newly observed indicators
* Historical comparisons
* Frequency analysis

---

### Prioritization

Argus ranks information using factors such as:

* CVSS severity
* Watchlist matches
* Source corroboration
* Historical observations

Instead of presenting hundreds of entries, it surfaces the highest-priority items.

---

### AI-Assisted Analysis *(Optional)*

Using Google's free Gemini API, Argus can explain why an entity or CVE may deserve attention.

The model is intentionally grounded only in the collected source material.

If evidence is missing, Argus explicitly reports:

> **"Not specified in source."**

It does not fabricate missing information.

---

### MITRE Mapping

Maps CWE weaknesses to MITRE ATT&CK techniques using an explicit lookup table.

Unknown mappings remain unknown rather than being inferred.

---

### Reporting

Generate a single canonical intelligence brief in multiple formats:

* Markdown
* HTML
* PDF
* JSON

All formats are rendered from the same internal data model to ensure consistency.

---

### Interfaces

Argus can be used through either:

* Interactive Streamlit dashboard
* Command-line interface

Both share the same backend implementation.

---

# Example Workflow

```
Threat Sources
      │
      ▼
Entity Extraction
      │
      ▼
Knowledge Graph
      │
      ▼
Historical Storage
      │
      ▼
Priority Engine
      │
      ▼
Daily Intelligence Brief
```

---

# What Argus Does Not Do

Argus intentionally avoids making claims it cannot support.

It currently does **not** determine:

* Whether a vulnerability is actively exploited in the wild.
* Whether your own infrastructure is affected.
* Automatic entity resolution (e.g. "Microsoft" vs "MSFT").
* Threat actor attribution.
* Campaign tracking.
* Sigma or YARA generation.
* Asset inventory correlation.

Those capabilities require additional data sources and are outside the current scope.

---

# Installation

```bash
git clone <repository>
cd argus

python3 -m venv venv
source venv/bin/activate

pip install pydantic \
            pyyaml \
            requests \
            beautifulsoup4 \
            networkx \
            langgraph \
            chromadb \
            reportlab \
            streamlit \
            pandas
```

Optional (AI enrichment):

```bash
export GEMINI_API_KEY="your-api-key"
```

---

# Usage

## Dashboard

```bash
streamlit run streamlit_app.py
```

Available views include:

* Dashboard
* Daily Brief
* Priority Feed
* Alerts
* CVEs
* Trending
* Knowledge Graph

---

## CLI

Fetch intelligence

```bash
python3 cli.py fetch
```

Security-only sources

```bash
python3 cli.py fetch --category security
```

AI enrichment

```bash
python3 cli.py fetch --enrich --enrich-limit 10
```

Generate priority list

```bash
python3 cli.py triage --watchlist "Fortinet,Ivanti"
```

Knowledge graph

```bash
python3 cli.py graph --top 10
python3 cli.py graph --neighbors "Samsung"
```

Trending

```bash
python3 cli.py trending
python3 cli.py trending --new
```

CVEs

```bash
python3 cli.py cves --hours 48
```

Alerts

```bash
python3 cli.py alerts --threshold CRITICAL
```

Generate reports

```bash
python3 cli.py brief --format markdown
python3 cli.py brief --format pdf
python3 cli.py brief --format json
```

---

# Configuration

Threat sources are configured through:

```
config/sources.yaml
```

Each source defines:

* Category
* Weight
* Enabled/Disabled state

No code changes are required to add or remove sources.

---

# Architecture

```
config/
└── sources.yaml

        │
        ▼

connectors/
├── web_connector.py
└── cve_connector.py

        │
        ▼

core/
├── service.py
├── enrichment.py
├── graph.py
├── history_store.py
├── alerts.py
├── triage.py
├── attack_mapping.py
├── clustering.py
├── brief_builder.py
└── renderers.py

        │
        ▼

CLI
Dashboard
Reports
```

---

# Roadmap

Current

* Threat intelligence collection
* CVE ingestion
* Knowledge graph
* Historical storage
* Daily intelligence briefs
* Priority ranking

Planned

* EPSS integration
* CISA Known Exploited Vulnerabilities (KEV)
* IOC extraction
* Sigma rule generation
* Asset inventory correlation
* Threat actor intelligence
* Detection engineering support

---

# Design Principles

Argus is built around a few simple principles:

* Prioritize signal over volume.
* Explain every recommendation.
* Preserve historical context.
* Stay lightweight.
* Never invent missing evidence.

---

# License

MIT

