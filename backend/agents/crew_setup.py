"""
Multi-agent pipeline wiring.

Detection, graph-building, simulation and the auto/escalate decision stay
deterministic. The Investigation and Decision agents only add a natural-language
EXPLANATION on top of those results; they never change a decision.

Safety: a decision can only be AUTO_EXECUTED for a known_attack. A final guard
re-checks this immediately before execution and, if violated, DOWNGRADES the
stored decision to PENDING_APPROVAL (it does not merely skip the execution).
"""
from backend.modules import (
    threat_detection,
    attack_investigation,
    response_simulation,
    decision_engine,
    incident_response,
    report_generator,
)
from backend.agents import investigation_agent, decision_agent

SAFE_AUTO_LAYER = "known_attack"


def _enforce_execution_guard(decision: dict, detection_layer) -> dict:
    """Return a decision that is safe to act on. Downgrades unsafe auto-execution."""
    if decision.get("decision") == "AUTO_EXECUTED" and (
        detection_layer != SAFE_AUTO_LAYER
        or decision.get("action") not in decision_engine.AUTO_EXECUTE_ACTIONS
    ):
        return {**decision, "decision": "PENDING_APPROVAL"}
    return decision


def run_pipeline(
    flagged_records: list[dict],
    source_ip: str,
    features: list[float],
    attack_type: str | None = None,
) -> dict:
    # Stage 1: Detection (deterministic ML; raises on invalid features)
    detection = threat_detection.predict(features)
    layer = detection.get("detection_layer")

    if attack_type is None:
        attack_type = "novel_anomaly" if layer == "novel_anomaly" else "unknown"

    # Stage 2: Investigation — deterministic graph + LLM explanation
    graph = attack_investigation.build_attack_graph(flagged_records)
    attack_path = attack_investigation.trace_path(graph, source_ip)
    investigation_note = investigation_agent.investigate(
        attack_path, attack_type=attack_type, confidence=detection["confidence"]
    )

    # Stage 3: Response simulation (deterministic scoring)
    simulated = response_simulation.simulate_responses(attack_path, detection["confidence"])
    best_action = simulated[0]

    # Stage 4: Decision — deterministic rule, then guard, THEN the LLM explanation
    # (so the explanation always describes the final, guarded decision).
    decision = decision_engine.decide(
        best_action, detection["confidence"], detection_layer=layer
    )
    decision = _enforce_execution_guard(decision, layer)
    decision_justification = decision_agent.explain_decision(decision, simulated)

    # Stage 5: Execute (simulated) only if the guard still passes right now
    execution_result = None
    decision = _enforce_execution_guard(decision, layer)
    if decision["decision"] == "AUTO_EXECUTED":
        execution_result = incident_response.execute_action(decision["action"], source_ip)

    # Stage 6: Report
    alert = {"attack_type": attack_type, "confidence_score": detection["confidence"]}
    report_text = report_generator.generate_report(alert, attack_path, decision)
    report_text += f"\nInvestigation notes:\n{investigation_note}\n"
    report_text += f"\nDecision justification:\n{decision_justification}\n"

    return {
        "detection": detection,
        "attack_path": attack_path,
        "investigation_note": investigation_note,
        "simulated_actions": simulated,
        "decision": decision,
        "decision_justification": decision_justification,
        "execution_result": execution_result,
        "report_text": report_text,
    }