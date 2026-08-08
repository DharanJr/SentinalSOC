"""
Module 4 — Attack Investigation & Threat Intelligence

Builds a directed network graph of host-to-host connections from flagged flow
records (using CICIDS2017 TrafficLabelling metadata or live alert streams)
and traces attacker movement paths (lateral movement, pivoting, entry points)
using NetworkX.

This module is strictly deterministic — zero LLM calls are involved in building
the graph or tracing paths.
"""
from pathlib import Path
import pandas as pd
import networkx as nx

DEFAULT_TRAFFIC_PARQUET = (
    Path(__file__).resolve().parent.parent.parent
    / "datasets"
    / "CICIDS2017"
    / "processed"
    / "traffic_labelling_clean.parquet"
)


def load_investigation_records(
    parquet_path: str | Path = DEFAULT_TRAFFIC_PARQUET,
    only_attacks: bool = True,
    limit: int | None = None,
) -> list[dict]:
    """Load cleaned network flow metadata records from TrafficLabelling parquet.

    Returns a list of standardized dicts with keys:
    src_ip, dst_ip, src_port, dst_port, timestamp, attack_type, is_attack, flow_id
    """
    path = Path(parquet_path)
    if not path.exists():
        raise FileNotFoundError(f"TrafficLabelling parquet file not found at {path}")

    df = pd.read_parquet(path)
    if only_attacks and "is_attack" in df.columns:
        df = df[df["is_attack"] == 1]

    if limit:
        df = df.head(limit)

    records = []
    for _, row in df.iterrows():
        records.append(
            {
                "src_ip": str(row.get("Source IP", "unknown")),
                "dst_ip": str(row.get("Destination IP", "unknown")),
                "src_port": int(row.get("Source Port", 0)),
                "dst_port": int(row.get("Destination Port", 0)),
                "timestamp": str(row.get("Timestamp", "")),
                "attack_type": str(row.get("Label", "BENIGN")),
                "is_attack": int(row.get("is_attack", 0)),
                "flow_id": str(row.get("Flow ID", "")),
            }
        )
    return records


def build_attack_graph(flagged_records: list[dict]) -> nx.DiGraph:
    """Build a directed host-to-host attack connection graph.

    flagged_records: list of dicts containing src_ip, dst_ip, and attack_type
    """
    graph = nx.DiGraph()

    for record in flagged_records:
        src = record.get("src_ip", record.get("Source IP", "unknown"))
        dst = record.get("dst_ip", record.get("Destination IP", "unknown"))
        attack_type = record.get("attack_type", record.get("Label", "unknown"))
        src_port = record.get("src_port", record.get("Source Port", 0))
        dst_port = record.get("dst_port", record.get("Destination Port", 0))
        timestamp = record.get("timestamp", record.get("Timestamp", ""))

        if graph.has_edge(src, dst):
            graph[src][dst]["weight"] += 1
            if attack_type not in graph[src][dst]["attack_types"]:
                graph[src][dst]["attack_types"].append(attack_type)
        else:
            graph.add_edge(
                src,
                dst,
                attack_type=attack_type,
                attack_types=[attack_type],
                src_port=src_port,
                dst_port=dst_port,
                timestamp=timestamp,
                weight=1,
            )

    return graph


def trace_path(graph: nx.DiGraph, source_ip: str) -> list[str]:
    """Return the longest reachable path from source_ip — representing the sequence
    of hosts an attacker accessed starting from the initial entry point.
    """
    if source_ip not in graph or graph.out_degree(source_ip) == 0:
        return [source_ip]

    try:
        lengths = nx.single_source_shortest_path_length(graph, source_ip)
        farthest_node = max(lengths, key=lengths.get)
        return nx.shortest_path(graph, source_ip, farthest_node)
    except Exception:
        return [source_ip]


def find_primary_attackers(graph: nx.DiGraph, top_n: int = 5) -> list[dict]:
    """Identify top primary attacker IPs ordered by out-degree (number of distinct target hosts)."""
    if len(graph) == 0:
        return []

    attackers = []
    for node in graph.nodes():
        out_deg = graph.out_degree(node)
        in_deg = graph.in_degree(node)
        if out_deg > 0:
            attackers.append(
                {
                    "ip": node,
                    "targets_count": out_deg,
                    "incoming_count": in_deg,
                }
            )

    attackers.sort(key=lambda x: (x["targets_count"], -x["incoming_count"]), reverse=True)
    return attackers[:top_n]


def get_attack_graph_summary(graph: nx.DiGraph) -> dict:
    """Return a comprehensive summary of the attack graph topology."""
    if len(graph) == 0:
        return {
            "total_nodes": 0,
            "total_edges": 0,
            "primary_attackers": [],
            "attack_types_observed": [],
        }

    attack_types = set()
    for _, _, edge_data in graph.edges(data=True):
        if "attack_types" in edge_data:
            attack_types.update(edge_data["attack_types"])
        elif "attack_type" in edge_data:
            attack_types.add(edge_data["attack_type"])

    primary_attackers = find_primary_attackers(graph, top_n=5)

    return {
        "total_nodes": graph.number_of_nodes(),
        "total_edges": graph.number_of_edges(),
        "primary_attackers": primary_attackers,
        "attack_types_observed": sorted(list(attack_types)),
    }


def load_and_build_attack_graph(
    parquet_path: str | Path = DEFAULT_TRAFFIC_PARQUET,
    only_attacks: bool = True,
    limit: int | None = 5000,
) -> tuple[nx.DiGraph, list[dict]]:
    """Convenience helper to load traffic labelling parquet data and construct graph."""
    records = load_investigation_records(parquet_path=parquet_path, only_attacks=only_attacks, limit=limit)
    graph = build_attack_graph(records)
    return graph, records
