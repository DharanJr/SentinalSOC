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
from backend.agents import llm_client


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
    the local LLM is unavailable."""
    payload = {"decision": decision, "simulated_actions": simulated_actions}

    text = llm_client.explain(SYSTEM_PROMPT, payload, max_tokens=250)
    if text is None:
        return (
            f"[LLM reasoning unavailable] "
            f"Chosen action: {decision['action']} ({decision['decision']}), "
            f"risk score {decision['risk_score']}."
        )
    return text
