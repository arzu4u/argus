"""
How likely is it? Learns only from what was known at the time, tests itself on the past, and says when it cannot know.

Input is a list of rows, one for each "who" and day:
    {"date": day number, "who": "Fortinet", "facts": {"name": number, text or None}, "y": 1, 0 or None (not known),
     "known": day number on which y was known}

Three methods compete on the past. A later one is used only when it is clearly better than the ones before it:
    average   how often it happens at all
    own past  how often it happened to this one, pulled towards the average when there is little history
    facts     logistic regression on all facts and the own past
"""
from __future__ import annotations
import bisect
import csv
import datetime
import io
import math
from collections import Counter

import numpy as np

MIN_EACH = 20           # fewer cases of "yes" or "no" than this: no forecast, only the count
OWN_PULL = 5            # the average counts as much as this many own cases
RIDGE = 3.0             # holds the weights of facts back, so that rare coincidences count little
MAX_BLOCKS = 40
MAX_FACTS = 40          # a forecast looks at no more than these, the strongest up to that day
OWN = "its own past"
MAX_CELLS = 1_000_000   # rows x facts of an event list, so that 8 GB of memory are enough
WARM_UP = 240           # days at the start of an event list which are not used: lists often begin with old cases
BANDS = (0, .02, .05, .1, .2, .4, .6, .8, 1.0001)
METHODS = ("average", "own past", "facts")


def day(text: str) -> int:
    return datetime.date.fromisoformat(str(text).strip()[:10]).toordinal()


def iso(number: int) -> str:
    return datetime.date.fromordinal(number).isoformat()


# ---------------------------------------------------------------- data

def rows_from_events(events: list[tuple[int, str, str]], target: str, days: int, as_of: int,
                     notes: list[str] | None = None) -> list[dict]:
    """events: (day, who, what happened). The question: does `target` happen to this one in the next `days` days?
    Periods do not overlap. Someone is included from its first event on. The last period has no answer yet."""
    events = sorted(e for e in events if e[0] <= as_of)
    if not events:
        return []
    kinds = sorted({k for _, _, k in events})
    seen: dict[str, dict[str, list[int]]] = {}
    for when, who, kind in events:
        seen.setdefault(who, {}).setdefault(kind, []).append(when)
    start = events[0][0] + WARM_UP
    cuts = range(as_of, start - 1, -days) if as_of >= start else [as_of]
    room = max(1, MAX_CELLS // (4 * len(seen) * len(cuts)))
    if len(kinds) > room:
        often = Counter(k for _, _, k in events)
        kinds = sorted({target, *sorted(kinds, key=lambda k: (-often[k], k))[:room]})
        if notes is not None:
            notes.append(f"Only the {len(kinds)} most frequent kinds of events are used, of {len(often)}.")
    rows = []
    for cut in sorted(cuts):
        for who, by_kind in seen.items():
            if min(d[0] for d in by_kind.values()) > cut:
                continue
            facts = {}
            for kind in kinds:
                dates = by_kind.get(kind, [])
                n = bisect.bisect_right(dates, cut)
                note = "" if len(kinds) == 1 else f"{kind}: "
                facts[f"{note}times in the last 90 days"] = n - bisect.bisect_right(dates, cut - 90)
                facts[f"{note}times in the last year"] = n - bisect.bisect_right(dates, cut - 365)
                facts[f"{note}times in all"] = n
                facts[f"{note}days since the last time"] = cut - dates[n - 1] if n else None
            hits = by_kind.get(target, [])
            answer = int(bisect.bisect_right(hits, cut + days) > bisect.bisect_right(hits, cut))
            rows.append({"date": cut, "who": who, "facts": facts, "known": cut + days,
                         "y": answer if cut + days <= as_of else None})
    return rows


YES, NO = {"yes", "y", "1", "true", "ja", "haan"}, {"no", "n", "0", "false", "nein", "nahi"}


def _value(text: str | None):
    text = (text or "").strip()
    if not text or text.lower() in ("unknown", "?", "none", "nan", "n/a"):
        return None                                   # not known is something else than "no"
    try:
        number = float(text)
        return number if math.isfinite(number) else None
    except ValueError:
        return text.lower()


def rows_from_csv(text: str, days: int, target: str | None = None, as_of: str | None = None) -> tuple[list[dict], str, list[str]]:
    """Reads one of two kinds of tables and returns (rows, question, notes).
    Events:  date, event, and if wanted who.          Each line is something that happened.
    Cases:   date, outcome (yes / no / empty), and if wanted who, known_on. Every other column is a fact."""
    if days < 1:
        raise ValueError("The number of days must be 1 or more.")
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    names = [(n or "").strip().lower() for n in reader.fieldnames or []]
    if len(set(names)) != len(names):
        raise ValueError("Two columns have the same name, or a column has no name.")
    reader.fieldnames = names
    if "date" not in names or not {"event", "outcome"} & set(names):
        raise ValueError('The table needs a column "date", and a column "event" or "outcome".')
    lines = []
    for number, line in enumerate(reader, 2):
        if None in line or None in line.values():
            raise ValueError(f"Line {number} has more or fewer columns than the first line.")
        if not any(v.strip() for v in line.values()):
            continue
        try:
            line["date"] = day(line["date"])
        except ValueError:
            raise ValueError(f'Line {number}: "{line["date"]}" is not a date like 2026-12-29.') from None
        line["_"] = number
        lines.append(line)
    if not lines:
        raise ValueError("The table has no lines.")

    if "event" in names:
        events = [(x["date"], (x.get("who") or "").strip() or "all", x["event"].strip().lower()) for x in lines if x["event"].strip()]
        kinds = sorted({e[2] for e in events})
        target = (target or (kinds[0] if len(kinds) == 1 else "")).strip().lower()
        if target not in kinds:
            raise ValueError("Say which event to forecast (target). In the table: " + ", ".join(kinds[:20]))
        end = day(as_of) if as_of else max(e[0] for e in events)
        notes: list[str] = []
        return rows_from_events(events, target, days, end, notes), f'"{target}" in the next {days} days', notes

    rows = []
    for x in lines:
        answer = x["outcome"].strip().lower()
        if answer and answer not in YES | NO | {"unknown", "?"}:
            raise ValueError(f'Line {x["_"]}: the outcome "{x["outcome"]}" is not yes, no or empty.')
        known = (x.get("known_on") or "").strip()
        try:
            known = day(known) if known else x["date"] + days
        except ValueError:
            raise ValueError(f'Line {x["_"]}: known_on "{known}" is not a date like 2026-12-29.') from None
        if known < x["date"]:
            raise ValueError(f'Line {x["_"]}: the outcome was known before the date of the facts.')
        rows.append({"date": x["date"], "who": (x.get("who") or "").strip() or "all", "known": known,
                     "y": 1 if answer in YES else 0 if answer in NO else None,
                     "facts": {k: _value(v) for k, v in x.items() if k not in ("date", "who", "outcome", "known_on", "_")}})
    return rows, "outcome", []


# ---------------------------------------------------------------- methods

class _Table:
    """All facts as numbers, made once. Numbers are used as logarithms, so 100 against 200 counts like 1 against 2.
    A missing value is a fact of its own. The own past counts as a fact too: for each row, only answers known on that day."""

    def __init__(self, rows):
        self.place = {id(r): i for i, r in enumerate(rows)}
        cells: dict[tuple, list] = {}
        for i, r in enumerate(rows):
            for k, v in r["facts"].items():
                if v is None:
                    cells.setdefault((k, "", "missing"), []).append((i, 1))
                elif isinstance(v, float | int):
                    cells.setdefault((k, "", "number"), []).append((i, math.copysign(math.log1p(abs(v)), v)))
                else:
                    cells.setdefault((k, v, "text"), []).append((i, 1))
        self.columns = sorted(c for c, found in cells.items() if c[2] == "number" or 5 <= len(found) < len(rows))
        self.x = np.zeros((len(rows), len(self.columns)))
        for j, c in enumerate(self.columns):
            at, values = zip(*cells[c])
            self.x[list(at), j] = values
        self.columns.append((OWN, "", "own"))
        self.x = np.c_[self.x, self._own_past(rows)]

    @staticmethod
    def _own_past(rows):
        answers = sorted((r["known"], r["who"], r["y"]) for r in rows if r["y"] is not None)
        count, yes, n, at, out = {}, 0, 0, 0, np.zeros(len(rows))
        for i in sorted(range(len(rows)), key=lambda i: rows[i]["date"]):
            while at < len(answers) and answers[at][0] <= rows[i]["date"]:
                _, who, y = answers[at]
                own = count.get(who, (0, 0))
                count[who], yes, n, at = (own[0] + y, own[1] + 1), yes + y, n + 1, at + 1
            average, own = (yes + 1) / (n + 2), count.get(rows[i]["who"], (0, 0))
            p = (own[0] + OWN_PULL * average) / (own[1] + OWN_PULL)
            out[i] = math.log(p / (1 - p))
        return out

    def of(self, rows):
        return self.x[[self.place[id(r)] for r in rows]]


class _Average:
    def __init__(self, rows, table=None):
        self.p = sum(r["y"] for r in rows) / len(rows)

    def predict(self, rows):
        return np.full(len(rows), self.p)


class _OwnPast:
    def __init__(self, rows, table=None):
        self.average, self.count = _Average(rows).p, {}
        for r in rows:
            yes, n = self.count.get(r["who"], (0, 0))
            self.count[r["who"]] = (yes + r["y"], n + 1)

    def predict(self, rows):
        found = (self.count.get(r["who"], (0, 0)) for r in rows)
        return np.array([(yes + OWN_PULL * self.average) / (n + OWN_PULL) for yes, n in found])


class _Facts:
    def __init__(self, rows, table):
        self.table = table
        x, y = table.of(rows), np.array([r["y"] for r in rows], float)
        self.mean, spread = x.mean(0), x.std(0)
        self.scale = np.divide(1, spread, out=np.zeros_like(spread), where=spread > 1e-9)      # always the same: says nothing
        x = (x - self.mean) * self.scale
        self.used = np.sort(np.argsort(-abs(x.T @ (y - y.mean())), kind="stable")[:MAX_FACTS])
        self._fit(x[:, self.used], y)

    def _ready(self, rows):
        return ((self.table.of(rows) - self.mean) * self.scale)[:, self.used]

    def _fit(self, x, y):
        z = np.c_[np.ones(len(x)), x]
        hold = np.full(z.shape[1], RIDGE)
        hold[0] = 1e-6
        w = np.zeros(z.shape[1])
        w[0] = math.log(y.mean() / (1 - y.mean()))

        def loss(w):
            t = z @ w
            return np.logaddexp(0, t).sum() - y @ t + (hold * w * w).sum() / 2
        now = loss(w)
        for _ in range(60):
            p = 1 / (1 + np.exp(-np.clip(z @ w, -35, 35)))
            step = np.linalg.solve((z * (p * (1 - p))[:, None]).T @ z + np.diag(hold), z.T @ (p - y) + hold * w)
            size = 1.0
            while size > 1e-8 and loss(w - size * step) > now:
                size /= 2
            w, before, now = w - size * step, now, loss(w - size * step)
            if before - now < 1e-7:
                break
        self.w = w

    def predict(self, rows):
        return 1 / (1 + np.exp(-np.clip(self.w[0] + self._ready(rows) @ self.w[1:], -35, 35)))

    def reasons(self, row, top=3):
        parts = self._ready([row])[0] * self.w[1:]
        said = []
        for j in np.argsort(-abs(parts)):
            k, _, what = self.table.columns[self.used[j]]
            if abs(parts[j]) < .1 or len(said) == top:
                break
            v = "often" if what == "own" and parts[j] > 0 else "seldom" if what == "own" else row["facts"].get(k)
            shown = "not known" if v is None else f"{v:g}" if isinstance(v, float | int) else v
            if any(x["fact"] == k for x in said):
                continue
            said.append({"fact": k, "value": shown,
                         "effect": "raises" if parts[j] > 0 else "lowers"})
        return said


_MAKE = {"average": _Average, "own past": _OwnPast, "facts": _Facts}


def _enough(rows) -> bool:
    yes = sum(r["y"] for r in rows)
    return yes >= MIN_EACH and len(rows) - yes >= MIN_EACH


# ---------------------------------------------------------------- test on the past, and forecast

def past_test(rows: list[dict], table: _Table) -> dict | None:
    """Goes through the past in order. Each forecast uses only answers which were known on that day. None: too little data."""
    answered = sorted((r for r in rows if r["y"] is not None), key=lambda r: r["date"])
    dates = sorted({r["date"] for r in answered})
    first = next((d for d in dates if _enough([r for r in answered if r["known"] <= d])), None)
    if first is None:
        return None
    dates = [d for d in dates if d >= first]
    size = max(1, -(-len(dates) // MAX_BLOCKS))
    blocks = [dates[i:i + size] for i in range(0, len(dates), size)]
    tested, p, block_of = [], {m: [] for m in METHODS}, []
    for number, block in enumerate(blocks):
        past = [r for r in answered if r["known"] <= block[0]]
        now = [r for r in answered if block[0] <= r["date"] <= block[-1]]
        for m in METHODS:
            p[m].extend(_MAKE[m](past, table).predict(now))
        tested.extend(now)
        block_of.extend([number] * len(now))
    y = np.array([r["y"] for r in tested], float)
    if len(blocks) < 5 or y.sum() < 10 or (1 - y).sum() < 10:
        return None
    block_of = np.array(block_of)
    wrong = {m: (np.array(p[m]) - y) ** 2 for m in METHODS}
    chosen = METHODS[0]
    for m in METHODS[1:]:
        gain = np.bincount(block_of, wrong[chosen] - wrong[m])          # for each stretch of time, so that one lucky month is not enough
        if gain.mean() > 2 * gain.std(ddof=1) / math.sqrt(len(gain)) and gain.mean() > 0:
            chosen = m
    p_chosen = np.array(p[chosen])
    bands = []
    for low, high in zip(BANDS, BANDS[1:]):
        inside = (p_chosen >= low) & (p_chosen < high)
        if inside.any():
            bands.append({"from": low, "to": min(high, 1), "cases": int(inside.sum()), "happened": int(y[inside].sum()),
                          "said": float(p_chosen[inside].mean())})
    average = float(wrong["average"].mean())
    return {"method": chosen, "cases": len(y), "happened": int(y.sum()), "since": iso(tested[0]["date"]),
            "until": iso(max(r["known"] for r in tested)), "bands": bands,
            "error": {m: float(wrong[m].mean()) for m in METHODS},
            "better": {m: 1 - float(wrong[m].mean()) / average if average else 0.0 for m in METHODS}}


def forecast(rows: list[dict]) -> dict:
    """Forecasts every row without an answer. {"ok", "problem", "warnings", "test", "average", "forecasts": [...]}, likeliest first."""
    open_rows = [r for r in rows if r["y"] is None]
    answered = [r for r in rows if r["y"] is not None]
    yes = sum(r["y"] for r in answered)
    result = {"ok": False, "problem": None, "warnings": [], "test": None, "forecasts": [],
              "answered": len(answered), "yes": yes, "average": yes / len(answered) if answered else None}
    table = _Table(rows)
    test = past_test(rows, table)
    if test is None:
        result["problem"] = (f"Too little data for a forecast: {yes} times yes and {len(answered) - yes} times no. "
                             f"Needed are {MIN_EACH} of each at the start, and more after that to test it.")
        return result
    result.update(ok=True, test=test)
    if test["method"] == "average":
        result["warnings"].append("Neither the facts nor its own past helped in the test. Everyone gets the average.")
    if max(test["better"].values()) > .9:
        result["warnings"].append("Too good to be true. A fact probably already holds the answer, or was written down later.")
    for date in sorted({r["date"] for r in open_rows}):
        past = [r for r in answered if r["known"] <= date]
        now = [r for r in open_rows if r["date"] == date]
        if not _enough(past):
            result["warnings"].append(f"{len(now)} from {iso(date)} left out: too little was known on that day.")
            continue
        own, model = _OwnPast(past), _MAKE[test["method"]](past, table)
        for r, p in zip(now, model.predict(now)):
            band = next((b for b in test["bands"] if b["from"] <= p < b["to"] or p >= 1), None)
            happened, periods = own.count.get(r["who"], (0, 0))
            result["forecasts"].append({
                "who": r["who"], "date": iso(date), "until": iso(r["known"]), "p": float(p),
                "own": {"happened": happened, "cases": periods}, "facts": r["facts"],
                "band": band and {"cases": band["cases"], "happened": band["happened"]},
                "reasons": model.reasons(r) if isinstance(model, _Facts) else []})
    result["forecasts"].sort(key=lambda f: (-f["p"], f["who"].lower()))
    return result


def percent(p: float) -> str:
    return "under 1%" if p < .01 else "over 99%" if p > .99 else f"{p:.0%}"
