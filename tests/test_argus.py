"""Everything that comes from the internet is replaced by small examples in the real format of each service."""
import datetime
import random
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from connectors import cve_connector, exploited_connector, web_connector      # noqa: E402
from core import alerts, attack_mapping, brief_builder, clustering, graph, history_store, renderers, service, triage      # noqa: E402

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def cve(number, score=None, text="A hole", **more):
    metrics = {} if score is None else {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "LOW"}}]}
    return {"cve": {"id": number, "published": "2026-12-29T00:00:00.000", "descriptions": [{"lang": "en", "value": text}], "metrics": metrics, **more}}


def kev(number, days_ago=1, ransomware="Unknown", product="VPN"):
    return {"cveID": number, "vendorProject": "Fortinet", "product": product, "vulnerabilityName": "n", "dateAdded": (NOW - days_ago * DAY).date().isoformat(),
            "shortDescription": "Allows <script>alert(1)</script> & more", "requiredAction": "Patch", "dueDate": "2027-01-10", "knownRansomwareCampaignUse": ransomware, "cwes": []}


FEED = b"""<?xml version="1.0"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>K</title><link>https://k.example</link>
<item><title>Kimwolf Botnet grows</title><link>https://k.example/1</link><description>short</description><content:encoded><![CDATA[<p>The <b>Kimwolf Botnet</b> hit evil.com</p>]]></content:encoded></item>
<item><title>Second Story</title><link>https://k.example/2</link><description>Kimwolf Botnet again</description></item></channel></rss>"""


@pytest.fixture
def net(monkeypatch, tmp_path):
    """The internet: change .cves, .kev, .epss, .down in a test."""
    state = SimpleNamespace(cves=[], kev=[kev("CVE-2020-1")], epss={}, down=set(), page_size=2000, asked=[])

    def get(url, params=None, **_):
        state.asked.append(url)
        for part in state.down:
            if part in url:
                raise cve_connector.requests.ConnectionError("no route")
        if "nvd" in url:
            i = params["startIndex"]
            data = {"totalResults": len(state.cves), "vulnerabilities": state.cves[i:i + state.page_size]}
        elif "epss" in url:
            data = {"data": [{"cve": c, "epss": str(state.epss[c])} for c in params["cve"].split(",") if c in state.epss]}
        elif "exploited" in url:
            data = {"vulnerabilities": state.kev}
        else:
            return SimpleNamespace(content=FEED, raise_for_status=lambda: None)
        return SimpleNamespace(json=lambda: data, raise_for_status=lambda: None)
    for module in (cve_connector, exploited_connector, web_connector):
        monkeypatch.setattr(module.requests, "get", get)
    monkeypatch.setattr(cve_connector.time, "sleep", lambda _: None)
    monkeypatch.setattr(exploited_connector, "CACHE", tmp_path / "kev.json")
    monkeypatch.setattr(history_store, "DB_PATH", tmp_path / "history.db")
    monkeypatch.setattr(service, "ENTITIES_FILE", tmp_path / "entities.json")
    monkeypatch.setattr(brief_builder, "ENTITIES_FILE", tmp_path / "entities.json")
    return state


# ---------- CVEs

@pytest.mark.parametrize("metrics, answer", [
    ({"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}}]}, ("CRITICAL", 9.3)),
    ({"cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}]}, ("HIGH", 7.5)),
    ({"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}},
                        {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}, ("CRITICAL", 9.8)),
    ({}, ("UNKNOWN", None)),
])
def test_severity(metrics, answer):
    assert cve_connector.CVEConnector._extract_severity(metrics) == answer


def test_all_pages_are_read_and_rejected_ones_left_out(net):
    net.page_size = 2
    net.cves = [cve(f"CVE-2026-{n}") for n in range(5)] + [cve("CVE-2026-9", vulnStatus="Rejected")]
    assert [c["id"] for c in service.get_cves()] == [f"CVE-2026-{n}" for n in range(5)]


# ---------- exploited holes

def test_an_old_hole_that_is_used_now_comes_first(net):
    net.cves = [cve("CVE-2026-1", 9.8), cve("CVE-2026-2", 2.0), cve("CVE-2026-3")]
    net.epss = {"CVE-2026-1": 0.4}
    found = triage.build_triage(top_n=3)["investigate_cves"]
    assert [c["id"] for c in found] == ["CVE-2020-1", "CVE-2026-1", "CVE-2026-2"]
    assert "Used by attackers" in found[0]["reasons"][0] and any("40%" in r for r in found[1]["reasons"])


def test_only_recent_entries_but_new_cves_are_marked(net):
    net.kev = [kev("CVE-2020-1", 100), kev("CVE-2026-1", 100, "Known")]
    net.cves = [cve("CVE-2026-1")]
    assert service.get_exploited(7)["cves"] == []
    found = triage.build_triage()["investigate_cves"]
    assert len(found) == 1 and "Used in ransomware attacks" in found[0]["reasons"]


def test_second_address_then_old_copy_then_a_clear_message(net, monkeypatch):
    net.down = {"cisa.gov"}
    assert service.get_exploited()["problem"] is None and "githubusercontent" in net.asked[1]
    net.down = {"exploited"}
    assert service.get_exploited()["problem"] is None                       # fresh copy, nothing asked
    monkeypatch.setattr(exploited_connector, "CACHE_HOURS", 0)
    old = service.get_exploited()
    assert len(old["cves"]) == 1 and "could not be updated" in old["problem"]
    exploited_connector.CACHE.write_text("broken")
    assert "could not be loaded" in service.get_exploited()["problem"]


def test_alerts(net):
    net.cves = [cve("CVE-2026-1", 9.8), cve("CVE-2026-2", 2.0, "Problem in Fortinet FortiOS"), cve("CVE-2026-3", None, "An algorithm")]
    result = service.get_alerts(watchlist=["fortinet", "go", " "])
    assert [(a.kind, a.subject) for a in result["alerts"]] == [("exploited", "CVE-2020-1"), ("cve", "CVE-2026-1"), ("watchlist_cve", "CVE-2026-2")]
    assert any("1 of 3 new CVEs have no rating yet" in line for line in result["log"])


# ---------- news

def test_a_feed(net, monkeypatch):
    monkeypatch.setattr("config.settings.load_sources", lambda: [SimpleNamespace(name="K", url="https://k.example/feed", kind="rss", category="security", weight=.9)])
    entities = service.fetch_sources()["entities"]
    names = [e["name"] for e in entities]
    assert "evil.com" in names and names.count("Kimwolf Botnet") >= 2
    kg = graph.KnowledgeGraph()
    kg.build(entities)
    assert "evil.com" not in kg.neighbors("Second Story") and not list(__import__("networkx").selfloop_edges(kg.graph))


def test_a_web_page_that_is_no_feed_is_reported(monkeypatch):
    monkeypatch.setattr(web_connector.requests, "get", lambda *a, **k: SimpleNamespace(content=b"<html><p>x</p></html>", raise_for_status=lambda: None))
    with pytest.raises(ValueError):
        web_connector.WebConnector().collect_feed("https://x.example")


def test_menus_go_and_the_article_stays():
    soup = web_connector.BeautifulSoup('<body><div class="site-nav">Menu</div><div class="layout with-sidebar"><main>Story <div class="navy-report">Ships</div>'
                                       '<div class="share">Share</div></main></div></body>', "html.parser")
    assert web_connector._clean_soup(soup).get_text(" ", strip=True) == "Story Ships"


@pytest.mark.parametrize("text, topics", [("he said it did harm", ["Other"]), ("New AI agents", ["AI"]), ("Exploits in ARM chips", ["Cyber", "Hardware"]),
                                          ("military intelligence captured", ["Other"])])
def test_topics_use_whole_words(text, topics):
    assert list(clustering.cluster_entities([{"name": "x", "context": text}])) == topics


@pytest.mark.parametrize("word, name, hit", [("Fortinet", "Fortinet FortiOS", True), ("go", "Algorithm", False), ("C++", "Visual C++ Runtime", True), ("", "x", False)])
def test_watchlist(word, name, hit):
    assert bool(alerts.check_watchlist([{"name": name}] * 3, [word])) is hit and len(alerts.check_watchlist([{"name": name}] * 3, [word])) <= 1


# ---------- history

def test_the_fast_ranking_agrees_with_the_single_answer(net):
    random.seed(1)
    conn = history_store._connect()
    for n in range(80):
        for _ in range(random.randint(1, 8)):
            conn.execute("INSERT INTO observations(entity_name, entity_type, observed_at, fetch_run_id) VALUES(?, 'T', ?, 'r')",
                         (f"e{n}", (NOW - random.random() * 12 * DAY).isoformat()))
    conn.commit()
    conn.close()
    fast = {t["entity"]: (t["recent_count"], t["older_count"], t["ratio"]) for t in history_store.get_trending(999)}
    single = {t["entity"]: (t["recent_count"], t["older_count"], t["ratio"]) for t in map(history_store.get_trend, (f"e{n}" for n in range(80))) if t["trend"] == "rising"}
    assert fast == single and len(fast) > 5
    shown = triage.build_triage()
    assert shown["trending_entities"] and shown["history_error"] is None and all(history_store.describe_rise(t) for t in history_store.get_trending())


# ---------- brief

def test_every_format_survives_text_from_the_internet(net):
    net.cves = [cve("CVE-2026-1", 9.8, "a<b and <img src=x onerror=alert(1)> **bold**")]
    service.save_entities([{"name": "<b>Evil", "type": "Term", "source": "S & T", "importance": "High", "plain_english": "<script>x</script>", "reason": ["a < b"]}])
    brief = service.get_brief(watchlist=["evil", "Fortinet"])
    page = renderers.to_html(brief)
    assert "<script" not in page and "<img" not in page and "&lt;script&gt;" in page and "<strong>CVE-2020-1</strong>" in page
    assert renderers.to_pdf_bytes(brief).startswith(b"%PDF")
    assert "Used by attackers now" in renderers.to_markdown(brief) and len(brief["watchlist_hits"]) == 2


def test_a_brief_without_internet_says_so(net):
    net.down = {"http"}
    brief = service.get_brief()
    assert len(brief["notes"]) == 2 and renderers.to_markdown(brief).count("**Incomplete:**") == 2 and renderers.to_pdf_bytes(brief)


def test_the_key_is_not_in_the_address(monkeypatch):
    from core import enrichment
    monkeypatch.setenv("GEMINI_API_KEY", "secret")

    class Answer:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def read(self): return b'{"candidates":[{"content":{"parts":[{"text":"{\\"importance\\": \\"high\\", \\"reason\\": \\"one\\"}"}]}}]}'

    def opened(request, timeout):
        assert "secret" not in request.full_url and request.get_header("X-goog-api-key") == "secret"
        return Answer()
    monkeypatch.setattr(enrichment.urllib.request, "urlopen", opened)
    done = enrichment.enrich_entity({"name": "X"})
    assert done["importance"] == "High" and done["reason"] == ["one"]


def test_attack_table_only_holds_real_looking_techniques():
    assert all(t.startswith("T1") for pairs in attack_mapping.CWE_TO_ATTACK.values() for t, _ in pairs)


# ---------- program

@pytest.mark.parametrize("command", ["cves", "alerts --watchlist fortinet", "brief", "triage", "exploited", "trending", "graph"])
def test_every_command(net, capsys, command, monkeypatch):
    import cli
    net.cves = [cve("CVE-2026-1", 9.8), cve("CVE-2026-3")]
    args = cli.build_parser().parse_args(command.split())
    args.func(args)
    assert capsys.readouterr().out


@pytest.mark.parametrize("button", ["📡 Fetch", "🌐 Build Graph", "📄 Daily Brief", "🚨 Alerts", "🛡 CVEs", "📈 Trending", "⭐ Priority Feed"])
def test_every_button_of_the_page(net, button):
    testing = pytest.importorskip("streamlit.testing.v1")
    net.cves = [cve("CVE-2026-1", 9.8), cve("CVE-2026-3")]
    page = testing.AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=30).run()
    next(b for b in page.sidebar.button if b.label == button).click().run()
    assert not page.exception, page.exception
    details = [b for b in page.button if "Open Details" in b.label]
    if details:
        details[0].click().run()
        assert not page.exception, page.exception
