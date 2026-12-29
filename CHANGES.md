# 29 December 2026

New:
- Holes that attackers really use (CISA KEV) and the chance of exploitation (EPSS): `cli.py exploited`, priority feed, alerts, brief, details.
- `kind: rss` in `config/sources.yaml`. Krebs is read as a feed now, so each article is separate and has its link.
- Watchlist also looks at CVEs, not only at news.
- Optional: `NVD_API_KEY` (faster), `GEMINI_MODEL`.
- Forecast: `cli.py forecast`, button in the page. By maker from CISA's list, or a yes/no question from your own table. Test on the
  past 2022 to 2026, 30 days ahead: error 21% smaller than giving everyone the average. The maker's own past does nearly all of it.
- Tests: `python3 -m pytest`

| Flaw | Fixed |
|---|---|
| CVEs with only a CVSS 4 rating counted as "unknown" and never gave an alert | Read; not rated ones have their own column |
| Only the first page of NVD was read | All pages |
| The PDF stopped with an error when a text held "<" | Works |
| Text from the internet could run as code in the HTML brief | Escaped |
| "ai" in "said" made a text an AI topic, "arm" in "harm" hardware | Whole words |
| Watchlist "Fortinet" did not find "Fortinet FortiOS"; "go" matched "algorithm" | Whole words, inside longer names |
| A page built as "content with-sidebar" was thrown away completely | The article stays |
| Names that came back after a silence broke the "rising" list in the priority feed, silently | Shown |
| The Gemini key was part of the web address | Sent as a header |
| Data went into the folder where the command was started | Always `argus/data` |
| Two ATT&CK links were wrong or could not be known (deserialization, memory errors) | Corrected, or left out |
