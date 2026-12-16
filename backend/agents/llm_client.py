"""
Local LLM client (Ollama) for the SentinelSOC explanation agents.

Rules this file enforces
------------------------
1. The LLM ONLY writes explanations. It never returns a decision, and nothing
   in this file can change a decision, action, risk score or execution.
2. If Ollama is off, slow, errors, or returns text that mentions an IP address
   or response action that was NOT in the data we gave it, we return None and
   the caller uses its plain template instead. The demo never breaks.

Settings (optional, put in .env; defaults shown):
    LLM_PROVIDER=ollama          # "ollama" or "none" (none = always use template)
    OLLAMA_BASE_URL=http://127.0.0.1:11434
    OLLAMA_MODEL=qwen2.5:3b
    OLLAMA_TIMEOUT_SECONDS=90
    OLLAMA_NUM_CTX=2048          # small context keeps VRAM use low on a 6 GB GPU

Quick self-test (PowerShell, from project root, venv active, Ollama running):
    python -m backend.agents.llm_client
"""
import json
import os
import re

import requests

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # noqa: BLE001  (dotenv missing is not fatal)
    pass

KNOWN_ACTIONS = {"block_ip", "isolate_host", "monitor_only"}
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def _provider() -> str:
    return os.environ.get("LLM_PROVIDER", "ollama").strip().lower()


def _base_url() -> str:
    return os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")


def _model() -> str:
    return os.environ.get("OLLAMA_MODEL", "qwen2.5:3b").strip()


def _timeout() -> float:
    try:
        return float(os.environ.get("OLLAMA_TIMEOUT_SECONDS", "90"))
    except ValueError:
        return 90.0


def _num_ctx() -> int:
    try:
        return int(os.environ.get("OLLAMA_NUM_CTX", "2048"))
    except ValueError:
        return 2048


def is_grounded(text: str, payload: dict) -> bool:
    """True only if the text mentions no IP address or response action that
    is absent from the payload we sent to the model."""
    payload_text = json.dumps(payload, default=str)
    allowed_ips = set(IPV4_PATTERN.findall(payload_text))
    for ip in IPV4_PATTERN.findall(text):
        if ip not in allowed_ips:
            return False

    allowed_actions = {a for a in KNOWN_ACTIONS if a in payload_text}
    for action in KNOWN_ACTIONS:
        if action in text and action not in allowed_actions:
            return False
    return True


def explain(system_prompt: str, payload: dict, max_tokens: int = 250) -> str | None:
    """Ask the local model for a short explanation of `payload`.

    Returns the explanation text, or None if the caller should use its
    template fallback (provider off, Ollama unreachable, empty or ungrounded
    answer)."""
    if _provider() != "ollama":
        return None

    body = {
        "model": _model(),
        "stream": False,
        "keep_alive": "10m",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(payload, default=str)},
        ],
        "options": {
            "temperature": 0,
            "num_predict": max_tokens,
            "num_ctx": _num_ctx(),
        },
    }
    try:
        response = requests.post(f"{_base_url()}/api/chat", json=body, timeout=_timeout())
        response.raise_for_status()
        text = response.json().get("message", {}).get("content", "")
    except Exception:  # noqa: BLE001  (any failure -> template fallback)
        return None

    text = THINK_BLOCK.sub("", text).strip()
    if not text:
        return None
    if not is_grounded(text, payload):
        return None
    return text


if __name__ == "__main__":
    print(f"provider={_provider()} model={_model()} url={_base_url()}")
    sample_payload = {
        "attack_path": ["192.168.10.5", "192.168.10.50"],
        "attack_type": "PortScan",
        "confidence": 0.97,
    }
    sample_system = (
        "You are a SOC assistant. Explain the attack path in 2 sentences. "
        "Only use the hosts and values given. Never invent IPs or actions."
    )
    result = explain(sample_system, sample_payload, max_tokens=120)
    if result is None:
        print("RESULT: None -> fallback template would be used.")
        print("Check: is Ollama running? Is the model pulled? (ollama list)")
    else:
        print("RESULT (grounded):")
        print(result)