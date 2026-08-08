"""
Multi-agent pipeline wiring — the "AI agents" part of the proposal.

Detection, graph-building, and the auto/escalate decision stay deterministic
(explainable, testable ML/rules) — that's a deliberate safety choice for a
system that can take real actions. The Investigation and Decision AGENTS add
an LLM-generated natural-language explanation on top of those deterministic
results, which is what makes this a reasoning system instead of a rule
pipeline, without letting the LLM's judgment control real actions.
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


def run_pipeline(flagged_records: list[dict], source_ip: str, features: list[float]) -> dict:
    # Stage 1: Detection (deterministic ML)
    detection = threat_detection.predict(features)

    # Stage 2: Investigation — deterministic graph + LLM explanation
    graph = attack_investigation.build_attack_graph(flagged_records)
    attack_path = attack_investigation.trace_path(graph, source_ip)
    investigation_note = investigation_agent.investigate(
        attack_path, attack_type="unknown", confidence=detection["confidence"]
    )

    # Stage 3: Response simulation (deterministic scoring)
    simulated = response_simulation.simulate_responses(attack_path, detection["confidence"])
    best_action = simulated[0]

    # Stage 4: Decision — deterministic rule + LLM explanation
    decision = decision_engine.decide(best_action, detection["confidence"])
    decision_justification = decision_agent.explain_decision(decision, simulated)

    # Stage 5: Auto-execute or leave pending for human approval
    execution_result = None
    if decision["decision"] == "AUTO_EXECUTED":
        execution_result = incident_response.execute_action(decision["action"], source_ip)

    # Stage 6: Report — now includes both agents' reasoning
    alert = {"attack_type": "unknown", "confidence_score": detection["confidence"]}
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
