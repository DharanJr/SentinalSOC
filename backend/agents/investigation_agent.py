"""
Investigation Agent — Module 4 (explanation only)

The graph path and every fact about it are computed deterministically here
(hop count, whether lateral movement is actually indicated, the attack stage
for the label, a suggested next step). The local LLM only turns those facts
into prose. Its text is then CHECKED; if it contradicts the facts, a
deterministic template is used instead. The LLM never decides anything.
"""
import re

from backend.agents import llm_client


SYSTEM_PROMPT_KNOWN = """You are a SOC investigation assistant. You receive facts that
were already computed by code about a DETECTED ATTACK. Write 2-4 plain sentences for a
human analyst.

Rules:
- Use ONLY the facts given. Never invent hosts, IPs, protocols, tools or events.
- State attack_stage exactly as given.
- If lateral_movement_confirmed is false, say the path is a single connection and do
  not claim lateral movement.
- Never say a host is compromised.
- Do not describe this flow as an anomaly or as unconfirmed.
- End with the suggested_next_step, in your own words."""

SYSTEM_PROMPT_NOVEL = """You are a SOC investigation assistant. You receive facts that
were already computed by code about an UNUSUAL FLOW flagged by anomaly detection. No known
attack is confirmed. Write 2-4 plain sentences for a human analyst.

Rules:
- Use ONLY the facts given. Never invent hosts, IPs, protocols, tools or events.
- Say this is an unusual flow flagged by anomaly detection and that no known attack is
  confirmed. Do not call any host an attacker and do not say a host is compromised.
- End with the suggested_next_step, in your own words."""

SYSTEM_PROMPT = SYSTEM_PROMPT_KNOWN   # kept for backward compatibility


def _stage_and_step(attack_type: str) -> tuple[str, str]:
    low = (attack_type or "").strip().lower()
    if low == "novel_anomaly":
        return (
            "Unclassified anomaly (no known attack confirmed)",
            "compare this flow with normal behaviour of both hosts and confirm or dismiss it before any response",
        )
    if low == "portscan":
        return ("Reconnaissance",
                "review firewall or IDS logs for the scanned ports and check whether the source is a known scanner")
    if low == "ddos" or low.startswith("dos"):
        return ("Impact (denial of service)",
                "check service availability and traffic volume on the target, and rate-limit or block the source if confirmed")
    if "patator" in low or low == "brute force":
        return ("Credential access (brute force)",
                "review authentication logs on the target for repeated failures and any successful login from the source")
    if low.startswith("web attack"):
        return ("Initial access (web application attack)",
                "review web server and WAF logs for requests from the source")
    if low == "bot":
        return ("Command and control (botnet)",
                "check the source host for outbound connections to unknown destinations")
    if low == "infiltration":
        return ("Infiltration (possible post-compromise activity)",
                "inspect the target host for unexpected processes or outbound transfers")
    if low == "heartbleed":
        return ("Initial access (service exploitation)",
                "check the target's TLS service version and patch status")
    return ("Unclassified (no stage mapping for this label)",
            "review logs for both hosts around the time of the flow")


def _facts(attack_path: list[str], attack_type: str, confidence: float) -> dict:
    stage, step = _stage_and_step(attack_type)
    distinct_hosts = list(dict.fromkeys(attack_path))
    return {
        "attack_path": list(attack_path),
        "attack_type": attack_type,
        "confidence": confidence,
        "hops": max(len(attack_path) - 1, 0),
        "lateral_movement_confirmed": len(distinct_hosts) > 2,
        "attack_stage": stage,
        "suggested_next_step": step,
    }


def _template(facts: dict) -> str:
    path = " -> ".join(facts["attack_path"])
    if facts["attack_type"] == "novel_anomaly":
        return (
            f"Anomaly detection flagged the flow {path} as unusual compared with learned benign traffic. "
            f"No known attack is confirmed, so an analyst must review it before any response. "
            f"Next step: {facts['suggested_next_step']}."
        )
    if facts["lateral_movement_confirmed"]:
        movement = "Several hosts are linked in this path, so possible pivoting should be checked."
    else:
        movement = "The path is a single connection; no lateral movement is indicated."
    return (
        f"Detected {facts['attack_type']} on {path} (confidence {facts['confidence']:.2f}). "
        f"Likely stage: {facts['attack_stage']}. {movement} "
        f"Next step: {facts['suggested_next_step']}."
    )


_NEGATION = re.compile(r"\b(no|not|without|nothing|isn't|aren't|unconfirmed)\b|n't", re.IGNORECASE)
_NOVEL_BANNED = ("attacker", "foothold", "exfiltrat", "exploit", "malicious", "this attack")
_KNOWN_BANNED = ("anomal", "no known attack", "novel", "unusual flow", "not confirmed")


def _is_acceptable(text: str, facts: dict) -> bool:
    """Reject LLM text that contradicts the computed facts."""
    low = text.lower()
    if "compromised" in low:
        return False

    if not facts["lateral_movement_confirmed"]:
        for sentence in re.split(r"(?<=[.!?])\s+", text):
            if "lateral" in sentence.lower() and not _NEGATION.search(sentence):
                return False

    if facts["attack_type"] == "novel_anomaly":
        if any(word in low for word in _NOVEL_BANNED):
            return False
        if "anomal" not in low:
            return False
    else:
        if any(phrase in low for phrase in _KNOWN_BANNED):
            return False
        stage = facts["attack_stage"]
        if not stage.startswith("Unclassified"):
            if stage.split(" (")[0].lower() not in low:
                return False
    return True


def investigate(attack_path: list[str], attack_type: str, confidence: float) -> str:
    """Returns a short investigation note (str). Uses the local LLM when it is
    available AND its text agrees with the computed facts; otherwise a
    deterministic template. Never raises because the LLM is unavailable."""
    facts = _facts(attack_path, attack_type, confidence)
    prompt = SYSTEM_PROMPT_NOVEL if attack_type == "novel_anomaly" else SYSTEM_PROMPT_KNOWN
    text = llm_client.explain(prompt, facts, max_tokens=300)
    if text is None or not _is_acceptable(text, facts):
        return _template(facts)
    return text