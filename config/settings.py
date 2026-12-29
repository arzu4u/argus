from __future__ import annotations
import yaml
from pathlib import Path
from pydantic import BaseModel

CONFIG_DIR = Path(__file__).parent
SOURCES_FILE = CONFIG_DIR / "sources.yaml"


class Source(BaseModel):
    name: str
    url: str
    kind: str = "web"           # web | rss | cve_api (CVEs are always read, see connectors/cve_connector.py)
    category: str = "general"   # general | security
    weight: float = 0.5
    enabled: bool = True


def load_sources(path: Path = SOURCES_FILE) -> list[Source]:
    data = yaml.safe_load(path.read_text())
    return [Source(**s) for s in data.get("sources", []) if s.get("enabled", True)]


def security_sources(path: Path = SOURCES_FILE) -> list[Source]:
    return [s for s in load_sources(path) if s.category == "security"]
