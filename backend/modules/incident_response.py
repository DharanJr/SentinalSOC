"""
Module 7 — Automated Incident Response

Executes low-risk actions automatically. In this scope, "executing" means
recording the action against the incident record — it does NOT touch any real
network device or firewall. Wire this to a real API (e.g. a firewall's REST
endpoint) only inside a sandboxed lab environment, never a production network.
"""


def execute_action(action: str, target_ip: str) -> dict:
    # Placeholder for a real integration (e.g. a firewall API call in your test sandbox).
    return {
        "action": action,
        "target_ip": target_ip,
        "status": "executed",
        "note": "Simulated execution — no real network device was contacted.",
    }
