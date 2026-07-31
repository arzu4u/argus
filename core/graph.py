from __future__ import annotations
import networkx as nx


class KnowledgeGraph:
    def __init__(self):
        self.graph = nx.Graph()

    def build(self, entities: list[dict], window_chars: int = 400) -> nx.Graph:
        """
        Only connects entities whose positions in the source text are
        within `window_chars` of each other — roughly a
        sentence-to-small-paragraph range — instead of connecting
        every entity in a document to every other entity.

        This is the fix for the graph-density problem flagged
        repeatedly: whole-document co-occurrence was producing graphs
        with ~70% of all possible edges present (129 nodes, 5,818
        edges observed in practice) — nodes were "connected" merely by
        appearing anywhere in the same article, regardless of whether
        they had anything to do with each other. Real sentence/
        paragraph boundaries would be more precise, but that needs
        structural info the current extractor doesn't preserve;
        character-distance is a cheap, no-new-dependency approximation
        that gets most of the benefit.

        Entities missing "position" (e.g. hand-built test data, or
        entities from a source that doesn't set it) fall back to the
        old whole-document behavior for backward compatibility.
        """
        by_source: dict[str, list[dict]] = {}
        for e in entities:
            by_source.setdefault(e.get("source", "unknown"), []).append(e)

        for source, group in by_source.items():
            for i, a in enumerate(group):
                self.graph.add_node(a["name"], type=a.get("type", "Unknown"))
                for b in group[i + 1:]:
                    a_pos, b_pos = a.get("position"), b.get("position")
                    if a_pos is not None and b_pos is not None:
                        if abs(a_pos - b_pos) > window_chars:
                            continue  # too far apart in the source text — not a real co-occurrence

                    self.graph.add_node(b["name"], type=b.get("type", "Unknown"))
                    w = self.graph[a["name"]][b["name"]]["weight"] + 1 \
                        if self.graph.has_edge(a["name"], b["name"]) else 1
                    self.graph.add_edge(a["name"], b["name"], weight=w, source=source)
        return self.graph

    def neighbors(self, name: str) -> list[str]:
        return list(self.graph.neighbors(name)) if name in self.graph else []

    def most_connected(self, top_n: int = 10, max_degree_ratio: float = 0.5) -> list[tuple[str, int]]:
        """
        max_degree_ratio: entities connected to more than this fraction
        of all nodes are excluded — a real entity rarely co-occurs with
        the majority of everything else extracted from a source; that
        pattern usually means boilerplate/chrome that slipped through
        extraction (a site name, a repeated menu phrase), not signal.
        """
        total_nodes = self.graph.number_of_nodes()
        cutoff = total_nodes * max_degree_ratio
        filtered = [(n, d) for n, d in self.graph.degree if d <= cutoff]
        return sorted(filtered, key=lambda x: x[1], reverse=True)[:top_n]
