"""
Module 9 — Incident Report Generation

Produces a plain-language summary of an incident. Starts as a string template
(no external dependency, always works for a demo); swap generate_report's body
for an LLM API call later if you want more natural-sounding prose.
"""


def generate_report(alert: dict, attack_path: list[str], decision: dict) -> str:
    return (
        f"Incident Summary\n"
        f"-----------------\n"
        f"Attack type: {alert.get('attack_type', 'unknown')}\n"
        f"Detection confidence: {alert.get('confidence_score', 0):.2f}\n"
        f"Attack path (lateral movement): {' -> '.join(attack_path)}\n"
        f"Recommended action: {decision['action']}\n"
        f"Decision: {decision['decision']}\n"
        f"Risk score: {decision['risk_score']}\n"
    )
