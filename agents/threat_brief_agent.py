"""
Argus daily brief — unlike a general OSINT summary, this pulls
security alerts in as first-class citizens, not just another entity
type. General news gives context; CVEs/watchlist hits drive urgency.
"""
from __future__ import annotations
from typing import TypedDict
from langgraph.graph import StateGraph, END

from argus.core.graph import KnowledgeGraph
from argus.core.alerts import check_cves, check_watchlist, Alert


class ArgusState(TypedDict):
    entities: list[dict]
    cves: list[dict]
    watchlist: list[str]
    alerts: list[Alert]
    graph_highlights: list[tuple[str, int]]
    brief: str


def gather(state: ArgusState) -> ArgusState:
    kg = KnowledgeGraph()
    kg.build(state["entities"])
    state["graph_highlights"] = kg.most_connected(top_n=10)

    state["alerts"] = check_cves(state["cves"]) + check_watchlist(
        state["entities"], state.get("watchlist", [])
    )
    return state


def compose(state: ArgusState) -> ArgusState:
    lines = ["# Argus Daily Brief", ""]

    if state["alerts"]:
        lines.append("## 🔴 Alerts")
        for a in state["alerts"]:
            lines.append(f"- [{a.severity}] {a.kind}: {a.subject} — {a.detail}")
        lines.append("")
    else:
        lines.append("## Alerts\nNone above threshold.\n")

    lines.append("## Most-connected entities today")
    for name, degree in state["graph_highlights"]:
        lines.append(f"- {name} ({degree} connections)")

    state["brief"] = "\n".join(lines)
    return state


def build_agent():
    graph = StateGraph(ArgusState)
    graph.add_node("gather", gather)
    graph.add_node("compose", compose)
    graph.set_entry_point("gather")
    graph.add_edge("gather", "compose")
    graph.add_edge("compose", END)
    return graph.compile()


if __name__ == "__main__":
    agent = build_agent()
    result = agent.invoke({"entities": [], "cves": [], "watchlist": []})
    print(result["brief"])
