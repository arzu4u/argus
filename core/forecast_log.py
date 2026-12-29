"""
Writes forecasts down on the day they are made and compares them later with what happened. A test on the past can flatter;
this cannot. Once written, a forecast is never changed.
"""
from __future__ import annotations
import datetime
import sqlite3
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "forecasts.db"
PAUSE = 7       # days between two entries for the same question, so that opening the page often does not count often


def _open() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS forecasts (question TEXT, made_on TEXT, who TEXT, until TEXT, p REAL, average REAL,
                   method TEXT, happened INTEGER, PRIMARY KEY (question, made_on, who))""")
    return con


def write_down(question: str, made_on: str, result: dict) -> bool:
    """All forecasts of the day, not only the good looking ones. False: written down less than a week ago."""
    if not result["forecasts"]:
        return False
    with closing(_open()) as con, con:
        last = con.execute("SELECT MAX(made_on) FROM forecasts WHERE question = ?", (question,)).fetchone()[0]
        if last and (datetime.date.fromisoformat(made_on) - datetime.date.fromisoformat(last)).days < PAUSE:
            return False
        con.executemany("INSERT INTO forecasts VALUES (?, ?, ?, ?, ?, ?, ?, NULL)", [
            (question, made_on, f["who"], f["until"], f["p"], result["average"], result["test"]["method"]) for f in result["forecasts"]])
    return True


def settle(question: str, dates: dict[str, list[str]], as_of: str) -> None:
    """dates: for each one, the days on which it happened. Only forecasts whose last day is completely over are judged."""
    with closing(_open()) as con, con:
        for made_on, who, until in con.execute(
                "SELECT made_on, who, until FROM forecasts WHERE question = ? AND happened IS NULL AND until < ?", (question, as_of)).fetchall():
            happened = any(made_on < d <= until for d in dates.get(who, []))
            con.execute("UPDATE forecasts SET happened = ? WHERE question = ? AND made_on = ? AND who = ?", (int(happened), question, made_on, who))


def score(question: str) -> dict:
    """better: how much smaller the error is than when everyone gets the average of that day. None before the first result."""
    with closing(_open()) as con:
        rows = con.execute("SELECT made_on, until, p, average, happened FROM forecasts WHERE question = ?", (question,)).fetchall()
    done = [r for r in rows if r[4] is not None]
    ours, plain = (sum((r[i] - r[4]) ** 2 for r in done) for i in (2, 3))
    return {"written": len(rows), "days": len({r[0] for r in rows}), "judged": len(done), "judged_days": len({r[0] for r in done}),
            "expected": sum(r[2] for r in done), "happened": sum(r[4] for r in done),
            "better": 1 - ours / plain if done and plain else None,
            "next": min((r[1] for r in rows if r[4] is None), default=None)}
