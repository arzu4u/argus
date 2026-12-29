"""
Keyword-based topic clustering — groups fetched entities/sources into
rough categories (AI, Cyber, Cloud, Hardware, Research, Government) so
a fetch result reads as "14 AI articles, 23 Cyber articles" instead of
a flat list of names.

Deliberately keyword-based, not a classifier model — matches the same
hardware-constraint reasoning as the rest of extraction. Every entity
lands in "Other" if nothing matches; that's honest (unclassified),
not a bug to hide.
"""
from __future__ import annotations

from core.match import mentions

TOPIC_KEYWORDS = {
    "AI": ["ai", "llm", "gpt", "claude", "gemini", "openai", "anthropic", "machine learning",
           "neural", "chatbot", "agent"],
    "Cyber": ["cve", "vulnerability", "vulnerabilities", "exploit", "malware", "botnet", "ransomware", "phishing",
              "breach", "attack", "hacker", "cisa", "apt", "threat"],
    "Cloud": ["aws", "azure", "gcp", "cloud", "kubernetes", "docker", "s3", "lambda"],
    "Hardware": ["chip", "processor", "gpu", "cpu", "arm", "nvidia", "intel", "amd", "esp32",
                 "iot", "device", "firmware"],
    "Government": ["government", "senate", "congress", "regulation", "policy", "white house",
                    "federal", "dhs", "nist"],
    "Research": ["research", "paper", "study", "university", "arxiv", "academic"],
}


def cluster_entities(entities: list[dict]) -> dict[str, list[dict]]:
    """
    Buckets entities by topic using keyword matches against name+context.
    An entity can land in multiple buckets if it matches multiple topics
    (e.g., "AWS breach" is both Cloud and Cyber) — that's realistic,
    not a bug; forcing single-category membership would just be wrong
    for genuinely cross-cutting stories.
    """
    buckets: dict[str, list[dict]] = {topic: [] for topic in TOPIC_KEYWORDS}
    buckets["Other"] = []

    for e in entities:
        haystack = f"{e.get('name', '')} {e.get('context', '')}"
        matched = False
        for topic, keywords in TOPIC_KEYWORDS.items():
            if any(mentions(kw, haystack) or mentions(kw + "s", haystack) for kw in keywords):
                buckets[topic].append(e)
                matched = True
        if not matched:
            buckets["Other"].append(e)

    return {topic: items for topic, items in buckets.items() if items}


def cluster_summary(entities: list[dict]) -> list[tuple[str, int]]:
    """(topic, count) pairs, sorted by count descending — the compact
    view: 'AI: 14, Cyber: 23, Cloud: 8' instead of a name dump."""
    clusters = cluster_entities(entities)
    return sorted(((topic, len(items)) for topic, items in clusters.items()),
                  key=lambda x: x[1], reverse=True)
