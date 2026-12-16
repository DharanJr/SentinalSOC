"""Regression tests for the two bad notes found in the first live run."""
import pytest

from backend.agents import investigation_agent as ia

PATH = ["172.16.0.1", "192.168.10.50"]

# Real texts the local model produced for known attacks (they contradicted the detection)
BAD_KNOWN = [
    "The attack appears to be a single connection from 172.16.0.1 to 192.168.10.50, indicative of a "
    "DDoS attack. Given the attack stage is Impact (denial of service), the unusual flow is likely an "
    "anomaly flagged by the system. No lateral movement has been confirmed.",
    "The attack path involved a single connection, indicative of a PortScan. This is an unusual flow "
    "flagged by anomaly detection, representing reconnaissance activity. No known attack is confirmed.",
]


@pytest.mark.parametrize("bad", BAD_KNOWN)
def test_known_attack_never_described_as_anomaly(monkeypatch, bad):
    monkeypatch.setattr(ia.llm_client, "explain", lambda *a, **k: bad)
    label = "DDoS" if "DDoS" in bad else "PortScan"
    note = ia.investigate(PATH, label, 1.0)
    assert note != bad
    assert "anomal" not in note.lower()


def test_prompts_are_separate_and_known_prompt_has_no_anomaly_language():
    assert "anomal" not in ia.SYSTEM_PROMPT_KNOWN.lower().replace("do not describe this flow as an anomaly", "")
    assert "anomaly detection" in ia.SYSTEM_PROMPT_NOVEL


@pytest.mark.parametrize("label", ["DDoS", "DoS Hulk", "PortScan", "Bot", "FTP-Patator",
                                   "Web Attack - XSS", "Infiltration", "Heartbleed", "SomethingNew"])
def test_template_always_passes_the_checker(label):
    facts = ia._facts(PATH, label, 0.97)
    assert ia._is_acceptable(ia._template(facts), facts)


def test_novel_template_passes_the_checker():
    facts = ia._facts(PATH, "novel_anomaly", 0.0)
    assert ia._is_acceptable(ia._template(facts), facts)