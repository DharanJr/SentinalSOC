"""
Module 6 — Autonomous Decision-Making

Takes the best simulated action + detection confidence and decides whether to
auto-execute or escalate to a human. This is the "risk score" logic referenced
in the proposal.
"""

AUTO_EXECUTE_ACTIONS = {"block_ip", "monitor_only"}   # low-disruption actions
ESCALATE_ACTIONS = {"isolate_host"}                    # high-disruption actions
CONFIDENCE_THRESHOLD_FOR_AUTO = 0.85


def decide(best_action: dict, confidence: float) -> dict:
    action = best_action["action"]

    if action in ESCALATE_ACTIONS or confidence < CONFIDENCE_THRESHOLD_FOR_AUTO:
        decision = "PENDING_APPROVAL"
    else:
        decision = "AUTO_EXECUTED"

    risk_score = round(1 - confidence, 3) if decision == "PENDING_APPROVAL" else round(1 - confidence, 3)

    return {
        "action": action,
        "decision": decision,
        "risk_score": risk_score,
    }
