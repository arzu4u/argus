"""
Renderers over the canonical brief JSON (see brief_builder.py). Each
function takes the SAME dict and produces a different presentation —
none of them recompute or re-derive facts, they only format what's
already in the JSON.
"""
from __future__ import annotations

STARS = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}


def _exploited_text(x: dict) -> str:
    return (f"added {x['added']}" + (f", fix by {x['due']}" if x.get("due") else "")
            + (", used in ransomware attacks" if x.get("ransomware") else "") + f": {x['detail']}")


def to_markdown(brief: dict) -> str:
    lines = ["# Argus Threat Brief", "", f"**Generated:** {brief['generated_at']}", ""]

    for note in brief.get("notes", []):
        lines += [f"**Incomplete:** {note}", ""]

    lines.append("## Executive Summary")
    s = brief["summary"]
    b = brief.get("summary_breakdown", {})
    ef = b.get("entity_findings", {})
    ca = b.get("cve_alerts", {})
    for level, label in (("critical", "Critical"), ("high", "High priority"),
                         ("medium", "Medium"), ("low", "Low priority")):
        breakdown_bits = []
        if ca.get(level):
            breakdown_bits.append(f"{ca[level]} CVE{'s' if ca[level] != 1 else ''}")
        if ef.get(level):
            breakdown_bits.append(f"{ef[level]} entity finding{'s' if ef[level] != 1 else ''}")
        breakdown_str = f" ({', '.join(breakdown_bits)})" if breakdown_bits else ""
        lines.append(f"- {s[level]} {label} findings{breakdown_str}")
    lines.append("")

    for level in ("Critical", "High", "Medium", "Low"):
        level_findings = [f for f in brief["findings"] if f["importance"] == level]
        if not level_findings:
            continue
        lines.append(f"## {level}")
        for f in level_findings:
            lines.append(f"### {f['entity']}")
            lines.append(f"**Importance:** {STARS.get(level, '')} {level}  ")
            lines.append(f"**Confidence:** {f.get('confidence', 0):.0%} (heuristic — see below)  ")
            lines.append(f"**Corroboration:** {f.get('source_count', 1)} source(s): {', '.join(f.get('sources', ['unknown']))}")
            lines.append("")
            lines.append(f"**Why it matters**  \n{f.get('explanation', 'n/a')}")
            if f.get("why"):
                lines.append("")
                for r in f["why"]:
                    lines.append(f"- {r}")
            if f.get("audience"):
                lines.append("")
                lines.append(f"**Who should care:** {', '.join(f['audience'])}")
            lines.append("")
            lines.append(f"**Recommendation:** {f.get('recommended_action', 'n/a')}")
            lines.append("")

    if brief.get("exploited"):
        lines.append("## Used by attackers now (CISA)")
        for x in brief["exploited"]:
            lines.append(f"- **{x['id']}** {_exploited_text(x)}")
        lines.append("")

    if brief["cve_alerts"]:
        lines.append("## CVE Alerts")
        for a in brief["cve_alerts"]:
            lines.append(f"- **[{a['severity']}]** {a['id']} — {a['detail']}")
        lines.append("")

    if brief["watchlist_hits"]:
        lines.append("## Watchlist Hits")
        for w in brief["watchlist_hits"]:
            lines.append(f"- {w['entity']} — {w['detail']}")
        lines.append("")

    if brief["graph_highlights"]:
        lines.append("## Trending / Most-Connected")
        for name, degree in brief["graph_highlights"]:
            lines.append(f"- {name} ({degree} connections)")
        lines.append("")

    lines.append("## References")
    for ref in brief["references"]:
        lines.append(f"- {ref}")

    lines.append("")
    lines.append("*Confidence scores are a computed heuristic (source count + "
                  "source reliability weight), not a statistical probability.*")

    return "\n".join(lines)


def to_html(brief: dict) -> str:
    import html as _html
    md_body = _html.escape(to_markdown(brief), quote=False)       # titles and descriptions come from the internet
    # Minimal, dependency-free markdown->html for our own known structure
    # (headers, bold, bullets) rather than pulling in a full md parser.
    import re
    html_lines = []
    for line in md_body.split("\n"):
        line = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", line)
        if line.startswith("### "):
            html_lines.append(f"<h3>{line[4:]}</h3>")
        elif line.startswith("## "):
            html_lines.append(f"<h2>{line[3:]}</h2>")
        elif line.startswith("# "):
            html_lines.append(f"<h1>{line[2:]}</h1>")
        elif line.startswith("- "):
            html_lines.append(f"<li>{line[2:]}</li>")
        elif line.strip() == "":
            html_lines.append("<br>")
        else:
            html_lines.append(f"<p>{line}</p>")

    body = "\n".join(html_lines)
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>Argus Threat Brief</title>
<style>
body {{ font-family: -apple-system, Arial, sans-serif; max-width: 800px; margin: 40px auto; color: #222; }}
h1 {{ border-bottom: 2px solid #333; padding-bottom: 8px; }}
h2 {{ color: #b33; margin-top: 30px; }}
h3 {{ background: #f2f2f2; padding: 6px 10px; border-left: 4px solid #b33; }}
li {{ margin-left: 20px; }}
</style></head>
<body>
{body}
</body></html>"""


def to_pdf_bytes(brief: dict) -> bytes:
    """Builds the PDF entirely in memory. to_pdf() below is a thin
    wrapper that writes these bytes to a path — both the CLI (file) and
    the dashboard (one-click download, no disk write needed) use this
    same function, not two separate PDF-building code paths."""
    import io
    from html import escape
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    def clean(value):
        """Every text escaped: reportlab reads "<" as a tag and stops at an unknown one."""
        if isinstance(value, str):
            return escape(value, quote=False)
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        return [clean(v) for v in value] if isinstance(value, (list, tuple)) else value
    brief = clean(brief)

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="FindingHeader", fontSize=13, textColor=colors.HexColor("#bb3333"),
                               spaceBefore=14, spaceAfter=4, fontName="Helvetica-Bold"))

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    story = [Paragraph("Argus Threat Brief", styles["Title"]),
             Paragraph(f"Generated: {brief['generated_at']}", styles["Normal"]),
             Spacer(1, 12)]
    story += [Paragraph(f"<b>Incomplete:</b> {note}", styles["Normal"]) for note in brief.get("notes", [])]

    s = brief["summary"]
    b = brief.get("summary_breakdown", {})
    ef = b.get("entity_findings", {})
    ca = b.get("cve_alerts", {})
    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    summary_items = []
    for level, label in (("critical", "Critical"), ("high", "High priority"),
                         ("medium", "Medium"), ("low", "Low priority")):
        breakdown_bits = []
        if ca.get(level):
            breakdown_bits.append(f"{ca[level]} CVE{'s' if ca[level] != 1 else ''}")
        if ef.get(level):
            breakdown_bits.append(f"{ef[level]} entity finding{'s' if ef[level] != 1 else ''}")
        breakdown_str = f" ({', '.join(breakdown_bits)})" if breakdown_bits else ""
        summary_items.append(ListItem(Paragraph(
            f"{s[level]} {label} findings{breakdown_str}", styles["Normal"])))
    story.append(ListFlowable(summary_items))
    story.append(Spacer(1, 12))

    for level in ("Critical", "High", "Medium", "Low"):
        level_findings = [f for f in brief["findings"] if f["importance"] == level]
        if not level_findings:
            continue
        story.append(Paragraph(level, styles["Heading2"]))
        for f in level_findings:
            story.append(Paragraph(f["entity"], styles["FindingHeader"]))
            story.append(Paragraph(
                f"Confidence: {f.get('confidence', 0):.0%} (heuristic) &nbsp;|&nbsp; "
                f"Sources: {', '.join(f.get('sources', ['unknown']))}", styles["Normal"]))
            story.append(Paragraph(f.get("explanation", "n/a"), styles["Normal"]))
            if f.get("why"):
                story.append(ListFlowable(
                    [ListItem(Paragraph(r, styles["Normal"])) for r in f["why"]]))
            if f.get("audience"):
                story.append(Paragraph(f"Who should care: {', '.join(f['audience'])}", styles["Normal"]))
            story.append(Paragraph(f"Recommendation: {f.get('recommended_action', 'n/a')}", styles["Normal"]))
            story.append(Spacer(1, 8))

    if brief.get("exploited"):
        story.append(Paragraph("Used by attackers now (CISA)", styles["Heading2"]))
        story.append(ListFlowable([ListItem(Paragraph(f"<b>{x['id']}</b> {_exploited_text(x)}", styles["Normal"])) for x in brief["exploited"]]))

    if brief["cve_alerts"]:
        story.append(Paragraph("CVE Alerts", styles["Heading2"]))
        story.append(ListFlowable([
            ListItem(Paragraph(f"[{a['severity']}] {a['id']} — {a['detail']}", styles["Normal"]))
            for a in brief["cve_alerts"]
        ]))

    if brief["watchlist_hits"]:
        story.append(Paragraph("Watchlist Hits", styles["Heading2"]))
        story.append(ListFlowable([ListItem(Paragraph(f"{w['entity']}: {w['detail']}", styles["Normal"])) for w in brief["watchlist_hits"]]))

    if brief["graph_highlights"]:
        story.append(Paragraph("Trending / Most-Connected", styles["Heading2"]))
        story.append(ListFlowable([
            ListItem(Paragraph(f"{name} ({degree} connections)", styles["Normal"]))
            for name, degree in brief["graph_highlights"]
        ]))

    story.append(Spacer(1, 16))
    story.append(Paragraph(
        "Confidence scores are a computed heuristic (source count + source "
        "reliability weight), not a statistical probability.",
        ParagraphStyle(name="Footnote", fontSize=8, textColor=colors.grey)))

    doc.build(story)
    return buffer.getvalue()


def to_pdf(brief: dict, output_path: str) -> str:
    """Thin wrapper: writes to_pdf_bytes()'s output to a file path.
    Used by the CLI; the dashboard calls to_pdf_bytes() directly for a
    one-click download with no disk write."""
    with open(output_path, "wb") as f:
        f.write(to_pdf_bytes(brief))
    return output_path
