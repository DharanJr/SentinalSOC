"""
Module 6 — Autonomous Decision-Making (deterministic, zero LLM calls)

Takes the best simulated action, the detection confidence and the detection
layer, and decides whether to auto-execute (simulated) or escalate to a human.

Policy (default-deny):
    AUTO_EXECUTED only if ALL are true:
        - detection_layer == "known_attack"
        - action is in AUTO_EXECUTE_ACTIONS (block_ip, monitor_only)
        - confidence >= CONFIDENCE_THRESHOLD_FOR_AUTO (0.85)
    Everything else -> PENDING_APPROVAL, including: novel_anomaly, benign,
    unknown or missing detection layer, isolate_host, unknown actions.

risk_score = round(1 - confidence, 3) is the DECISION RISK (how risky it is to
act without a human). It is 1 - P(attack) from Layer 1, so it is NOT a measure
of threat severity or asset impact.
"""

AUTO_EXECUTE_ACTIONS = {"block_ip", "monitor_only"}   # low-disruption actions
ESCALATE_ACTIONS = {"isolate_host"}                    # high-disruption actions
AUTO_ELIGIBLE_LAYERS = {"known_attack"}
CONFIDENCE_THRESHOLD_FOR_AUTO = 0.85


def decide(best_action: dict, confidence: float, detection_layer: str | None = None) -> dict:
    action = best_action["action"]

    auto_allowed = (
        detection_layer in AUTO_ELIGIBLE_LAYERS
        and action in AUTO_EXECUTE_ACTIONS
        and action not in ESCALATE_ACTIONS
        and confidence >= CONFIDENCE_THRESHOLD_FOR_AUTO
    )
    decision = "AUTO_EXECUTED" if auto_allowed else "PENDING_APPROVAL"

    return {
        "action": action,
        "decision": decision,
        "risk_score": round(1 - confidence, 3),
    }