"""Product 2 - Identity attack-path / campaign clustering.

Group true-positive outcomes into actor sessions, order them, and recognise the
recurring Credential-Harvester shape - all without any external attribution.
Uses networkx to build the technique co-occurrence graph for the notebook.
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import networkx as nx


_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _parse(time: str) -> datetime:
    return datetime.strptime(time, _FMT).replace(tzinfo=timezone.utc)


def _observable_actor(o: dict) -> tuple | None:
    account = o.get("account_id")
    access_key = o.get("access_key_id")
    principal = o.get("principal")
    has_account = account not in (None, "", "?")
    has_stable_identity = any(
        value not in (None, "", "?") for value in (access_key, principal)
    )
    if not has_account or not has_stable_identity:
        return None

    return tuple(
        str(value) if value not in (None, "", "?") else ""
        for value in (
            account,
            access_key,
            o.get("source_ip"),
            principal,
            o.get("principal_type"),
        )
    )


def observable_sessions(outcomes: list[dict], gap_minutes: int = 60) -> dict[str, list[dict]]:
    """Group true-positive outcomes only by observable actor and time continuity.

    campaign_id, session_key, and campaign labels are deliberately ignored.
    """
    if isinstance(gap_minutes, bool) or not isinstance(gap_minutes, int) \
            or gap_minutes <= 0:
        raise ValueError("gap_minutes must be a positive integer")
    grouped: dict[tuple, list[dict]] = defaultdict(list)
    for index, o in enumerate(outcomes):
        if o["disposition"] != "TP":
            continue
        actor = _observable_actor(o)
        if actor is None:
            actor = ("unidentified-event", str(index))
        grouped[actor].append(o)

    sessions: dict[str, list[dict]] = {}
    gap = timedelta(minutes=gap_minutes)
    for actor_index, actor_events in grouped.items():
        ordered = sorted(actor_events, key=lambda o: o["event_time"])
        window: list[dict] = []
        for o in ordered:
            if window:
                if _parse(o["event_time"]) - _parse(window[-1]["event_time"]) > gap:
                    key = _session_name(actor_index, window)
                    sessions[key] = window
                    window = []
            window.append(o)
        if window:
            key = _session_name(actor_index, window)
            sessions[key] = window
    return sessions


def _session_name(actor: tuple, events: list[dict]) -> str:
    start = min(o["event_time"] for o in events)
    return json.dumps([actor, start], separators=(",", ":"))


def _ordered_tactics(events: list[dict]) -> list[str]:
    seq = []
    for o in sorted(events, key=lambda e: e["event_time"]):
        if not seq or seq[-1] != o["tactic"]:
            seq.append(o["tactic"])
    return seq


def build(
    outcomes: list[dict],
    session_gap_minutes: int = 60,
    campaign_labels: dict[str, dict] | None = None,
) -> dict:
    tp = [o for o in outcomes if o["disposition"] == "TP"]
    sessions = observable_sessions(tp, gap_minutes=session_gap_minutes)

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

    result = {
        "n_sessions": len(sessions),
        "n_harvester_sessions": len(harvester),
        "harvester_share": round(len(harvester) / len(sessions), 3) if sessions else 0.0,
        "representative_chain": list(representative),
        "graph_nodes": sorted(g.nodes()),
        "graph_top_edges": top_edges,
        "example_session": _example(harvester),
    }
    if campaign_labels is not None:
        result["external_evaluation"] = evaluate_campaign_labels(
            outcomes,
            campaign_labels,
            session_gap_minutes=session_gap_minutes,
        )
    return result


def _example(harvester: dict) -> dict:
    if not harvester:
        return {}
    sk, evs = max(harvester.items(), key=lambda kv: len(kv[1]))
    steps = [{"time": o["event_time"], "event": o["event_name"],
              "tactic": o["tactic"], "rule": o["rule_id"]}
             for o in sorted(evs, key=lambda e: e["event_time"])]
    return {"session_key": sk, "account_id": evs[0]["account_id"],
            "source_ip": evs[0]["source_ip"], "steps": steps}


def evaluate_campaign_labels(
    outcomes: list[dict],
    labels: dict[str, dict],
    session_gap_minutes: int = 60,
) -> dict:
    """Evaluate observable clustering against external campaign truth.

    Labels are not passed to observable_sessions and cannot affect grouping.
    """
    tp = [o for o in outcomes if o["disposition"] == "TP"]
    sessions = observable_sessions(tp, gap_minutes=session_gap_minutes)
    external_ids = set()
    homogeneity_scores = []
    for events in sessions.values():
        campaign_ids = {
            labels[event["event_id"]]["campaign_id"]
            for event in events
            if event["event_id"] in labels
            and labels[event["event_id"]].get("campaign_id")
        }
        if campaign_ids:
            external_ids.update(campaign_ids)
            homogeneity_scores.append(1.0 if len(campaign_ids) == 1 else 0.0)
    observed = sum(1 for score in homogeneity_scores if score == 1.0)
    return {
        "n_observed_sessions": len(sessions),
        "n_external_campaign_ids": len(external_ids),
        "n_homogeneous_sessions": observed,
        "homogeneous_session_share":
            round(observed / len(homogeneity_scores), 3)
            if homogeneity_scores else 0.0,
        "labels_used_for_evaluation_only": True,
    }
