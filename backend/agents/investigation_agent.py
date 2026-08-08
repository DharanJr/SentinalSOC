"""
Investigation Agent — Module 4 upgrade

Wraps the deterministic NetworkX path (backend/modules/attack_investigation.py)
with an LLM call that explains the finding in natural language, grounded ONLY
in the graph data it's given. The graph traversal itself stays deterministic
and testable — the LLM's job is explanation, not deciding facts, so it can't
"hallucinate" which hosts were involved.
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


SYSTEM_PROMPT = """You are a SOC investigation assistant. You are given a confirmed
attack path (a list of hosts an attacker moved through, taken from a network graph)
and the type of attack detected. Write a short investigation note (3-5 sentences) for
a human analyst explaining:
1. What the path suggests about attacker behavior (e.g. lateral movement, pivoting).
2. Which stage of a typical attack this looks like (reconnaissance / initial access /
   lateral movement / exfiltration — pick the best fit).
3. What the analyst should look at next.

Rules: Only use the hosts and attack_type given to you — never invent host names,
IPs, or facts not present in the input. If the path has only one host, say there is
no confirmed lateral movement yet rather than speculating."""


def investigate(attack_path: list[str], attack_type: str, confidence: float) -> str:
    """Returns a natural-language investigation note. Falls back to a template
    if no API key is configured, so the pipeline never breaks in a demo."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return (
            f"[LLM reasoning unavailable — no ANTHROPIC_API_KEY set] "
            f"Path: {' -> '.join(attack_path)}. Detected type: {attack_type} "
            f"(confidence {confidence:.2f})."
        )

    payload = {
        "attack_path": attack_path,
        "attack_type": attack_type,
        "confidence": confidence,
    }

    client = _get_client()
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=300,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": json.dumps(payload)}],
    )
    return "".join(block.text for block in response.content if hasattr(block, "text"))
