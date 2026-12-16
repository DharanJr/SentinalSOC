"""Tests that the investigation note can never contradict the computed facts."""
import pytest

from backend.agents import investigation_agent as ia

TWO_HOSTS = ["172.16.0.1", "192.168.10.50"]
THREE_HOSTS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def with_llm(monkeypatch, text):
    monkeypatch.setattr(ia.llm_client, "explain", lambda *a, **k: text)


def test_facts_two_host_path_is_not_lateral():
    facts = ia._facts(TWO_HOSTS, "PortScan", 1.0)
    assert facts["hops"] == 1
    assert facts["lateral_movement_confirmed"] is False
    assert facts["attack_stage"] == "Reconnaissance"


def test_facts_three_host_path_is_lateral():
    assert ia._facts(THREE_HOSTS, "Bot", 0.9)["lateral_movement_confirmed"] is True


def test_llm_unavailable_uses_template(monkeypatch):
    with_llm(monkeypatch, None)
    note = ia.investigate(TWO_HOSTS, "PortScan", 1.0)
    assert "Reconnaissance" in note and "no lateral movement is indicated" in note


def test_good_llm_text_is_used(monkeypatch):
    good = ("This looks like reconnaissance, a single connection between the two hosts "
            "with no lateral movement. Check the firewall logs.")
    with_llm(monkeypatch, good)
    assert ia.investigate(TWO_HOSTS, "PortScan", 1.0) == good


@pytest.mark.parametrize("bad", [
    "The attacker is moving laterally through the network.",   # lateral claim, path is one hop
    "Lateral movement from 172.16.0.1 to 192.168.10.50 is likely.",
    "Host 192.168.10.50 is compromised. Reconnaissance stage.",
    "A DDoS spike was seen.",                                  # stage word missing
])
def test_contradicting_llm_text_is_replaced(monkeypatch, bad):
    with_llm(monkeypatch, bad)
    note = ia.investigate(TWO_HOSTS, "PortScan", 1.0)
    assert note != bad
    assert "no lateral movement is indicated" in note


def test_novel_anomaly_is_never_called_an_attack(monkeypatch):
    with_llm(monkeypatch, "The attacker is establishing a foothold via lateral movement.")
    note = ia.investigate(TWO_HOSTS, "novel_anomaly", 0.0)
    assert "attacker" not in note.lower()
    assert "No known attack is confirmed" in note


def test_novel_anomaly_good_text_accepted(monkeypatch):
    good = "Anomaly detection flagged an unusual flow; no known attack is confirmed. Compare it with normal behaviour."
    with_llm(monkeypatch, good)
    assert ia.investigate(TWO_HOSTS, "novel_anomaly", 0.0) == good


def test_signature_and_return_type(monkeypatch):
    with_llm(monkeypatch, None)
    assert isinstance(ia.investigate(["1.1.1.1"], "unknownlabel", 0.5), str)