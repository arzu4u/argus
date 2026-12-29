"""One rule for "does this text name that term": whole words, any case. "go" is not in "algorithm"."""
from __future__ import annotations
import re


def mentions(term: str, text: str | None) -> bool:
    term = term.strip()
    return bool(term) and re.search(rf"(?<!\w){re.escape(term)}(?!\w)", text or "", re.IGNORECASE) is not None
