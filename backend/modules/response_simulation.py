"""
Module 5 — Response Simulation Engine

Scores a small set of candidate response actions by (risk reduced, disruption
caused) so the decision engine can pick the best one. This is a rule-based
cost model, not a live network simulation — deliberately simple, and easy to
explain in a viva.
"""

CANDIDATE_ACTIONS = ["block_ip", "isolate_host", "monitor_only"]

# (risk_reduction, disruption_cost) — both on a 0-1 scale, tune these
ACTION_SCORES = {
    "block_ip": (0.7, 0.2),
    "isolate_host": (0.9, 0.6),
    "monitor_only": (0.1, 0.0),
}


def simulate_responses(attack_path: list[str], confidence: float) -> list[dict]:
    """Return each candidate action with a computed net_benefit score."""
    results = []
    for action in CANDIDATE_ACTIONS:
        risk_reduction, disruption = ACTION_SCORES[action]
        # Weight risk reduction by how confident detection is, and by path length
        # (a longer confirmed lateral-movement path makes stronger action more justified).
        weighted_benefit = risk_reduction * confidence * (1 + 0.1 * len(attack_path))
        net_benefit = weighted_benefit - disruption
        results.append({"action": action, "net_benefit": round(net_benefit, 3)})
    return sorted(results, key=lambda r: r["net_benefit"], reverse=True)
