"""Product 2 - Identity attack-path / campaign clustering.

Group true-positive outcomes into actor sessions, order them, and recognise the
recurring Credential-Harvester shape - all without any external attribution.
Uses networkx to build the technique co-occurrence graph for the notebook.
"""
from __future__ import annotations

from collections import defaultdict

import networkx as nx


def _ordered_tactics(events: list[dict]) -> list[str]:
    seq = []
    for o in sorted(events, key=lambda e: e["event_time"]):
        if not seq or seq[-1] != o["tactic"]:
            seq.append(o["tactic"])
    return seq


def build(outcomes: list[dict]) -> dict:
    tp = [o for o in outcomes if o["disposition"] == "TP"]

    sessions: dict[str, list[dict]] = defaultdict(list)
    for o in tp:
        sessions[o["session_key"]].append(o)

    # technique co-occurrence graph (edge if two techniques appear in a session)
    g = nx.Graph()
    for evs in sessions.values():
        techs = sorted({o["attack_name"] for o in evs})
        for t in techs:
            g.add_node(t)
        for i in range(len(techs)):
            for j in range(i + 1, len(techs)):
                a, b = techs[i], techs[j]
                if g.has_edge(a, b):
                    g[a][b]["weight"] += 1
                else:
                    g.add_edge(a, b, weight=1)

    # signature: a session that spans Discovery -> (Collection or Impact)
    def is_harvester(evs) -> bool:
        tactics = {o["tactic"] for o in evs}
        return "Discovery" in tactics and ({"Collection", "Impact"} & tactics != set())

    harvester = {sk: evs for sk, evs in sessions.items() if is_harvester(evs)}

    # most common ordered tactic chain among harvester sessions
    chain_counter = defaultdict(int)
    for evs in harvester.values():
        chain_counter[tuple(_ordered_tactics(evs))] += 1
    representative = max(chain_counter.items(), key=lambda kv: kv[1])[0] if chain_counter else ()

    top_edges = sorted(
        ({"a": a, "b": b, "weight": d["weight"]} for a, b, d in g.edges(data=True)),
        key=lambda e: -e["weight"])[:12]

    return {
        "n_sessions": len(sessions),
        "n_harvester_sessions": len(harvester),
        "harvester_share": round(len(harvester) / len(sessions), 3) if sessions else 0.0,
        "representative_chain": list(representative),
        "graph_nodes": sorted(g.nodes()),
        "graph_top_edges": top_edges,
        "example_session": _example(harvester),
    }


def _example(harvester: dict) -> dict:
    if not harvester:
        return {}
    sk, evs = max(harvester.items(), key=lambda kv: len(kv[1]))
    steps = [{"time": o["event_time"], "event": o["event_name"],
              "tactic": o["tactic"], "rule": o["rule_id"]}
             for o in sorted(evs, key=lambda e: e["event_time"])]
    return {"session_key": sk, "account_id": evs[0]["account_id"],
            "source_ip": evs[0]["source_ip"], "steps": steps}
