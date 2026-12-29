"""
General-purpose web connector — fetches a page and does lightweight
entity extraction (domains + notable capitalized phrases). No heavy
NLP library (spaCy etc.) on purpose — not worth the RAM/disk cost on
constrained hardware for what's essentially headline-level extraction.

Content extraction uses BeautifulSoup, not a hand-rolled tag tracker —
semantic <nav>/<footer>/<header> tags alone aren't reliable. Many real
sites (CISA's included — built on the U.S. Web Design System) put
chrome in <div class="usa-footer">, <div id="menu-primary">, etc.
instead of semantic HTML5 tags. This strips both: known semantic tags,
AND any element whose class/id matches common chrome naming patterns,
AND prefers <main>/<article> content when the page provides one.

This is intentionally simple. Swap in a real NER model later if you
want richer entities and have the hardware for it.
"""
from __future__ import annotations
import re
import requests
from bs4 import BeautifulSoup

REAL_TLDS = {
    "com", "org", "net", "gov", "edu", "io", "co", "info", "biz", "dev",
    "app", "ai", "in", "uk", "de", "fr", "jp", "cn", "ru", "us", "ca", "au",
}
DOMAIN_RE = re.compile(r"\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})\b")
# Naive "looks like a proper noun phrase" matcher: 1-3 capitalized words in a row
PROPER_NOUN_RE = re.compile(r"\b([A-Z][a-zA-Z0-9]+(?:\s[A-Z][a-zA-Z0-9]+){0,2})\b")

STOPWORDS = {
    "The", "This", "That", "These", "Those", "A", "An", "It", "In", "On", "For", "With",
    # Common sentence-starting connectors/adverbs — capitalized only because they
    # begin a sentence, not because they're proper nouns. "According to CISA..."
    # was matching "According" as an entity before this list existed.
    "According", "However", "Additionally", "Meanwhile", "Also", "Furthermore",
    "Therefore", "Moreover", "Nevertheless", "Despite", "Although", "Because",
    "Given", "Unlike", "Since", "While", "Both", "Either", "Neither", "Under",
    "Over", "Across", "Within", "Without", "Before", "After", "During", "Through",
    "Between", "Among", "Around", "Beyond", "Rather", "Instead", "Still", "Yet",
    "Perhaps", "Indeed", "Overall", "Finally", "Initially", "Recently", "Currently",
    "Previously", "Typically", "Generally", "Specifically", "Essentially", "Actually",
    "Basically", "Clearly", "Obviously", "Importantly", "Notably", "Interestingly",
    "Surprisingly", "Unfortunately", "Fortunately", "Meaning", "Following", "Once",
}

SKIP_TAGS = {"script", "style", "noscript", "nav", "header", "footer", "aside", "form"}

# Compared with whole words of a class name: "site-nav" is a menu, "navy-report" is not.
CHROME_KEYWORDS = {
    "nav", "menu", "footer", "header", "sidebar", "widget", "banner",
    "social", "share", "cookie", "subscribe", "breadcrumb", "skip-link",
    "skip-to", "advertisement", "advert", "promo", "newsletter",
    "site-footer", "site-header", "global-nav", "usa-footer", "usa-banner",
    "usa-nav", "comment", "related-post", "pagination", "search-form",
}


def _is_chrome(tag) -> bool:
    classes = " ".join(tag.get("class", [])).lower()
    tag_id = (tag.get("id") or "").lower()
    words = f" {re.sub(r'[^a-z0-9]+', ' ', f'{classes} {tag_id}')} "
    return any(f" {kw.replace('-', ' ')} " in words for kw in CHROME_KEYWORDS)


def _clean_soup(soup: BeautifulSoup) -> BeautifulSoup:
    for tag in soup.find_all(SKIP_TAGS):
        tag.decompose()
    for tag in soup.find_all(True):
        if tag.name in ("html", "body") or not tag.parent:
            continue
        # A frame such as <div class="content with-sidebar"> holds the article itself.
        if _is_chrome(tag) and tag.name not in ("main", "article") and not tag.find(["main", "article"]):
            tag.decompose()
    return soup


class WebConnector:
    def validate(self) -> bool:
        return True

    def collect_feed(self, url: str, max_items: int = 30, max_chars: int = 6000) -> list[dict]:
        """The articles of an RSS or Atom feed: [{"title", "url", "text"}]."""
        resp = requests.get(url, timeout=15, headers={"User-Agent": "Argus/0.2"})
        resp.raise_for_status()
        feed = BeautifulSoup(resp.content, "xml")
        articles = []
        for item in feed.find_all(["item", "entry"])[:max_items]:
            def field(*names):
                return next((t.get_text(" ", strip=True) for n in names if (t := item.find(n, recursive=False))), "")
            body = BeautifulSoup(field("encoded", "content", "description", "summary"), "html.parser").get_text(" ", strip=True)
            link = item.find("link", recursive=False)
            articles.append({"title": field("title"), "url": (link.get("href") or link.get_text(strip=True)) if link else "",
                             "text": f"{field('title')}. {body}"[:max_chars]})
        if not articles:
            raise ValueError("no articles found; is this address an RSS or Atom feed?")
        return articles

    def collect(self, url: str, max_chars: int = 20000) -> dict:
        resp = requests.get(url, timeout=15, headers={"User-Agent": "Argus/0.2"})
        resp.raise_for_status()

        soup = BeautifulSoup(resp.content, "html.parser")
        soup = _clean_soup(soup)

        main = soup.find("main") or soup.find("article") or soup

        text = main.get_text(separator=" ", strip=True)[:max_chars]
        return {"url": url, "text": text}

    def extract_entities(self, text: str, source: str, context_chars: int = 100) -> list[dict]:
        entities = []
        seen = set()

        def _context(match) -> str:
            start = max(0, match.start() - context_chars)
            end = min(len(text), match.end() + context_chars)
            return text[start:end].strip()

        for m in DOMAIN_RE.finditer(text):
            name = m.group(1).lower()
            tld = name.rsplit(".", 1)[-1]
            if name not in seen and tld in REAL_TLDS:
                seen.add(name)
                entities.append({
                    "name": name, "type": "Domain", "source": source,
                    "context": _context(m), "position": m.start(),
                })

        for m in PROPER_NOUN_RE.finditer(text):
            name = m.group(1)
            first_word = name.split()[0]
            if name in seen or first_word in STOPWORDS or len(name) < 3:
                continue
            seen.add(name)
            entities.append({
                "name": name, "type": "Term", "source": source,
                "context": _context(m), "position": m.start(),
            })

        return entities
