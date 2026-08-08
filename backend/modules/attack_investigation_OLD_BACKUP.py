"""
Module 4 — Attack Investigation & Threat Intelligence

Builds a directed graph of host-to-host connections from flagged records and
traces the path an attacker likely took (lateral movement).
"""
import networkx as nx


def build_attack_graph(flagged_records: list[dict]) -> nx.DiGraph:
    """flagged_records: list of {"src_ip": ..., "dst_ip": ..., "attack_type": ...}"""
    graph = nx.DiGraph()
    for record in flagged_records:
        graph.add_edge(
            record["src_ip"],
            record["dst_ip"],
            attack_type=record.get("attack_type", "unknown"),
        )
    return graph


def trace_path(graph: nx.DiGraph, source_ip: str) -> list[str]:
    """Return the longest reachable path from source_ip — a simple stand-in for
    'how far did the attacker get'. Swap for a smarter traversal later if needed.
    """
    if source_ip not in graph:
        return [source_ip]
    lengths = nx.single_source_shortest_path_length(graph, source_ip)
    farthest_node = max(lengths, key=lengths.get)
    return nx.shortest_path(graph, source_ip, farthest_node)
