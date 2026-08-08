"""
Decision Agent — Module 6 upgrade

The actual auto-execute vs. escalate DECISION stays deterministic
(backend/modules/decision_engine.py) — a security system should never let an
LLM's variable judgment decide whether to take a live network action; that
logic must be predictable and testable. This agent's job is narrower and
safer: given the decision that was already made by the rule-based engine, it
writes a natural-language justification an analyst can read, grounded only in
the numbers it's handed.
"""
import os
import json

import anthropic

_client = None


def _get_client():
    global _client
    if _client is None:
        _client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))
    return _client


SYSTEM_PROMPT = """You are a SOC decision-support assistant. You are given: a
chosen response action, whether it was auto-executed or sent for human approval,
a risk score, and the simulated scores for all candidate actions that were
considered. Write a short justification (2-4 sentences) explaining why this
action was chosen over the alternatives, referencing the actual numbers given.

Rules: Only reference the actions and numbers provided — never invent
alternative actions or scores not present in the input. Do not change or
second-guess the decision itself; your job is only to explain it clearly."""


def explain_decision(decision: dict, simulated_actions: list[dict]) -> str:
    """Returns a natural-language justification. Falls back to a template if
    no API key is configured."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return (
            f"[LLM reasoning unavailable — no ANTHROPIC_API_KEY set] "
            f"Chosen action: {decision['action']} ({decision['decision']}), "
            f"risk score {decision['risk_score']}."
        )

    payload = {"decision": decision, "simulated_actions": simulated_actions}

    client = _get_client()
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=250,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": json.dumps(payload)}],
    )
    return "".join(block.text for block in response.content if hasattr(block, "text"))
