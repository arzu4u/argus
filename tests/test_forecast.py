"""The forecast must learn only from the past, find what is there, and find nothing where nothing is."""
import datetime
import random
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cli                                                          # noqa: E402
from connectors import exploited_connector                          # noqa: E402
from core import forecast, forecast_log, service                    # noqa: E402

START = forecast.day("2022-01-01")


def cases(seed, chance, n=1200, facts=lambda r: {"x": r.random()}, who=lambda r: f"w{r.randrange(30)}"):
    r, rows = random.Random(seed), []
    for i in range(n):
        f, w, d = facts(r), who(r), START + i
        rows.append({"date": d, "known": d + 30, "who": w, "facts": f, "y": int(r.random() < chance(f, w))})
    return rows


def test_random_numbers_give_no_pattern():
    for seed in range(12):
        rows = cases(seed, lambda f, w: .2, facts=lambda r: {f"x{i}": r.random() * 100 for i in range(30)})
        assert forecast.forecast(rows)["test"]["method"] == "average"


def test_a_fact_that_matters_is_found_and_named():
    rows = cases(1, lambda f, w: .6 if f["strike"] else .1, facts=lambda r: {"strike": int(r.random() < .3), "moon": r.random()})
    d = START + 1300
    rows += [{"date": d, "known": d + 30, "who": "w1", "facts": {"strike": s, "moon": .5}, "y": None} for s in (0, 1)]
    result = forecast.forecast(rows)
    assert result["test"]["method"] == "facts"
    high, low = result["forecasts"]
    assert .5 < high["p"] < .7 and .05 < low["p"] < .16
    assert high["reasons"][0]["fact"] == "strike" and high["reasons"][0]["effect"] == "raises"


def test_own_past_is_preferred_when_it_is_enough():
    rows = cases(2, lambda f, w: .7 if w in ("w1", "w2", "w3") else .05)
    assert forecast.forecast(rows)["test"]["method"] == "own past"


def test_answers_are_not_used_before_they_were_known(monkeypatch):
    rows = cases(3, lambda f, w: .3)
    seen = []

    class Spy(forecast._Average):
        def __init__(self, past, table=None):
            super().__init__(past)
            self.newest = max(r["known"] for r in past)

        def predict(self, now):
            seen.append(min(r["date"] for r in now) - self.newest)
            return super().predict(now)
    monkeypatch.setitem(forecast._MAKE, "average", Spy)
    forecast.past_test(rows, forecast._Table(rows))
    assert len(seen) > 20 and min(seen) >= 0


def test_changing_the_future_does_not_change_the_past():
    events = [(START + i * 9, f"m{i % 7}", "hit") for i in range(200)]
    cut = START + 900
    a = forecast.rows_from_events(events, "hit", 30, cut)
    b = forecast.rows_from_events([e for e in events if e[0] <= cut] + [(cut + 1, "m1", "hit")] * 50, "hit", 30, cut)
    assert a == b and any(r["y"] is None for r in a)


def test_too_little_data_is_said():
    result = forecast.forecast(cases(4, lambda f, w: .1, n=40))
    assert not result["ok"] and "Too little data" in result["problem"] and result["forecasts"] == []
    assert not forecast.forecast([])["ok"]


def test_a_fact_that_holds_the_answer_gives_a_warning():
    rows = cases(5, lambda f, w: f["late"], facts=lambda r: {"late": int(r.random() < .3)})
    assert "Too good to be true" in " ".join(forecast.forecast(rows)["warnings"])


def test_not_known_is_not_no():
    rows, _, _ = forecast.rows_from_csv("date,outcome,strike\n2024-01-01,yes,\n2024-01-02,,no\n2024-01-03,unknown,3\n", 30)
    assert [r["y"] for r in rows] == [1, None, None]
    assert [r["facts"]["strike"] for r in rows] == [None, "no", 3.0]


def test_events_answer_and_periods():
    text = "\ufeffDate,Event\n2020-01-01,strike\n" + "".join(f"{forecast.iso(forecast.day('2020-01-01') + d)},{e}\n" for d, e in ((400, "strike"), (425, "Shutdown"), (460, "strike")))
    rows, question, _ = forecast.rows_from_csv(text, 30, "shutdown")
    assert question == '"shutdown" in the next 30 days' and {r["who"] for r in rows} == {"all"}
    assert rows[-1]["y"] is None and rows[-1]["facts"]["shutdown: days since the last time"] == 35
    assert [r["y"] for r in rows].count(1) == 1 and all(b["date"] - a["date"] == 30 for a, b in zip(rows, rows[1:]))


@pytest.mark.parametrize("text, said", [
    ("day,outcome\n1,2\n", 'needs a column "date"'), ("date,outcome\n29.12.2026,yes\n", "Line 2"), ("date,outcome\n2026-01-01,perhaps\n", "not yes, no or empty"),
    ("date,outcome\n", "no lines"), ("date,outcome\n2026-01-01,yes,3\n", "more or fewer"), ("date,event\n2026-01-01,a\n2026-01-02,b\n", "which event"),
    ("date,outcome,known_on\n2026-02-01,yes,2026-01-01\n", "before the date"), ("date,date,outcome\n1,1,1\n", "same name"), ("", "needs a column")])
def test_a_bad_table_says_what_is_wrong(text, said):
    with pytest.raises(ValueError, match=said):
        forecast.rows_from_csv(text, 30)


def test_many_kinds_of_events_stay_small():
    r, notes = random.Random(6), []
    events = [(START + r.randrange(1500), f"c{i % 200}", f"e{r.randrange(900)}") for i in range(8000)] + [(START, "c1", "rare")]
    rows = forecast.rows_from_events(events, "rare", 30, START + 1500, notes)
    assert len(rows) * len(rows[0]["facts"]) <= forecast.MAX_CELLS * 1.2 and "most frequent" in notes[0]
    assert "rare: times in all" in rows[0]["facts"]


# ---------------------------------------------------------------- CISA's list and the logbook

@pytest.fixture
def kev(monkeypatch, tmp_path):
    """300 makers' entries over four years: Often every 20 days, the others seldom."""
    r = random.Random(7)
    today = datetime.datetime.now(datetime.timezone.utc).date()
    known = {}
    for i in range(75):
        known[f"CVE-1-{i}"] = {"maker": "Often", "added": (today - datetime.timedelta(days=1 + i * 20)).isoformat()}
    for i in range(300):
        known[f"CVE-2-{i}"] = {"maker": f"Seldom {i % 90}", "added": (today - datetime.timedelta(days=r.randrange(1, 1500))).isoformat()}
    state = {"known": known, "problem": None}
    monkeypatch.setattr(exploited_connector, "load_kev", lambda: (state["known"], state["problem"]))
    monkeypatch.setattr(exploited_connector, "CACHE", tmp_path / "kev.json")
    monkeypatch.setattr(forecast_log, "DB_PATH", tmp_path / "forecasts.db")
    return state


def test_makers(kev, capsys):
    result = service.get_forecast(30)
    assert result["forecasts"][0]["who"] == "Often" and result["forecasts"][0]["p"] > .8
    assert result["log"]["written"] == len(result["forecasts"]) == 91 and result["log"]["judged"] == 0
    assert service.get_forecast(30)["log"]["written"] == 91                     # not twice in a week
    cli.main(["forecast", "--who", "often, Acme"])
    out = capsys.readouterr().out
    assert "Often" in out and "Acme: no history here" in out and "Seldom" not in out and "Test on the past" in out


def test_an_old_copy_is_not_read_as_silence(kev):
    old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=50)).timestamp()
    exploited_connector.CACHE.write_text(f'{{"saved": {old}, "data": {{}}}}')
    kev["problem"] = "50 days old"
    result = service.get_forecast(30)
    assert result["list_problem"] and forecast.day(result["as_of"]) <= datetime.date.today().toordinal() - 49


def test_logbook_judges_only_what_is_over(tmp_path, monkeypatch):
    monkeypatch.setattr(forecast_log, "DB_PATH", tmp_path / "f.db")
    result = {"average": .1, "test": {"method": "own past"}, "forecasts": [
        {"who": w, "until": "2026-01-31", "p": p} for w, p in (("A", .8), ("B", .1), ("C", .1))]}
    assert forecast_log.write_down("q", "2026-01-01", result) and not forecast_log.write_down("q", "2026-01-07", result)
    dates = {"A": ["2026-01-31"], "B": ["2026-01-01"], "C": ["2026-02-01"]}       # B: on the day itself, C: a day too late
    forecast_log.settle("q", dates, "2026-01-31")
    assert forecast_log.score("q")["judged"] == 0
    forecast_log.settle("q", dates, "2026-02-01")
    s = forecast_log.score("q")
    assert (s["judged"], s["happened"]) == (3, 1) and s["better"] > .5
    forecast_log.settle("q", {}, "2026-03-01")
    assert forecast_log.score("q")["happened"] == 1                             # a result never changes


def test_a_broken_logbook_does_not_stop_the_forecast(kev, monkeypatch):
    def broken(*_):
        raise sqlite3.OperationalError("disk full")
    monkeypatch.setattr(forecast_log, "write_down", broken)
    result = service.get_forecast(30)
    assert result["ok"] and "disk full" in " ".join(result["warnings"])


def test_page(kev, monkeypatch):
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_file(str(Path(cli.__file__).parent / "streamlit_app.py"), default_timeout=60).run()
    next(b for b in page.sidebar.button if "Forecast" in b.label).click().run()
    assert not page.exception and "Often" in str(page.dataframe[0].value) and len(page.dataframe) == 2
    page.radio[0].set_value("My own table").run()
    assert not page.exception
