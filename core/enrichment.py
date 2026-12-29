"""
Enrichment — turns a bare entity name into "what is it / why does it
matter / who's affected," the way a person actually reads it.

Uses Google Gemini's free tier (Flash-Lite) — no paid API required.
Get a key at https://aistudio.google.com/apikey, no credit card needed.
Free tier has rate limits (roughly 15-30 requests/minute, ~1,000+/day
on Flash-Lite as of mid-2026) — plenty for enriching a handful of
terms per fetch run, but don't loop this over thousands of entities.

Deliberately grounded: the model is only allowed to use the context
snippet it's given, not its own training knowledge, because a fast-
moving malware/threat-actor name can be newer than the model's
knowledge cutoff — guessing from memory there is how you get a
confident-sounding wrong answer, which is worse than no answer.
"""
from __future__ import annotations
import os
import json
import urllib.request
import urllib.error

MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash-lite")
API_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"

SYSTEM_PROMPT = """You assess whether a non-expert reader should care
about a named entity, using ONLY the context snippet provided — never
your own background knowledge, since the entity may be newer than
your training data.

Reply with ONLY a JSON object, no markdown, no preamble:
{
  "category": "one short label, e.g. Malware / Threat Actor / Company / Tool / Vulnerability / Other",
  "importance": "Critical | High | Medium | Low",
  "reason": ["short bullet", "short bullet"],
  "audience": ["who this affects, e.g. Home users", "SOC teams"],
  "plain_english": "one sentence explaining what this is",
  "recommended_action": "one short, concrete next step, or 'None needed' if purely informational",
  "grounded": true
}

Importance scale — use exactly these definitions, don't invent your own:
- Critical: context indicates active/ongoing exploitation or attack
- High: context indicates it affects many organizations or systems
- Medium: notable industry news, not urgent
- Low: background/reference information only

If the context does not give you enough to fill a field, use "not
specified in source" for that field (or an empty list for reason/
audience) — do not guess or fill in from general knowledge. If the
context gives you nothing usable at all, return {"grounded": false}
and omit the other fields.
"""


def enrich_entity(entity: dict) -> dict:
    """Returns the entity dict with enrichment fields merged in.
    Falls back to the un-enriched entity (with an error note) if the
    call fails, rather than crashing a whole fetch run over one entity.

    Note: "trend" (rising/stable/falling) is deliberately NOT included —
    that requires comparing against history across multiple fetch runs,
    which doesn't exist yet (no persistent store). Adding it here would
    mean asking the model to guess, which is worse than omitting it.
    """
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return {**entity, "enrichment_error": "GEMINI_API_KEY not set (get a free one at aistudio.google.com/apikey)"}

    user_msg = f"Entity: {entity['name']}\nContext: {entity.get('context', '')}"

    payload = json.dumps({
        "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"parts": [{"text": user_msg}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 300},
    }).encode()

    req = urllib.request.Request(
        API_URL,
        data=payload,
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},  # not in the address: addresses end up in logs
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        text = text.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        parsed = json.loads(text)
        for key in ("reason", "audience"):          # sometimes one text instead of a list
            if isinstance(parsed.get(key), str):
                parsed[key] = [parsed[key]]
        if "importance" in parsed:
            parsed["importance"] = str(parsed["importance"]).strip().capitalize()
        return {**entity, **parsed, "name": entity["name"]}
    except urllib.error.HTTPError as e:
        if e.code == 429:
            return {**entity, "enrichment_error": "rate limited — free tier RPM/RPD exceeded, wait and retry"}
        return {**entity, "enrichment_error": f"HTTP {e.code}: {e.read().decode()[:200]}"}
    except Exception as e:
        return {**entity, "enrichment_error": str(e)}


def enrich_batch(entities: list[dict], limit: int = 5) -> list[dict]:
    """
    Enriches at most `limit` entities — enrichment costs an API call
    per entity, so this is NOT run over every extracted term by
    default. Caller decides which entities are worth the cost (see
    cli.py's selection logic: type == "Term", ranked by frequency).
    """
    enriched = []
    for entity in entities[:limit]:
        enriched.append(enrich_entity(entity))
    enriched.extend(entities[limit:])  # rest pass through untouched
    return enriched

