import pytest

from core.policy import PolicyConfig, evaluate_policy


def test_short_password_fails_policy() -> None:
    report = evaluate_policy("short", 10, {"findings": []})
    assert report["compliance"] == "FAIL"
    assert any("Too short" in w for w in report["warnings"])


def test_passphrase_passes_policy() -> None:
    pwd = "CorrectHorseBatteryStaple2024!"
    attack_report = {"findings": []}
    result = evaluate_policy(pwd, 90, attack_report)
    assert result["compliance"] == "PASS"
    assert result["pattern_risk"] in ("NONE", "LOW")


def test_dictionary_penalty_triggers_fail() -> None:
    findings = [
        {"attack": "Dictionary Attack", "weight": 60, "severity": "HIGH"},
        {"attack": "Hybrid Attack", "weight": 20, "severity": "LOW"},
    ]
    result = evaluate_policy("password123", 40, {"findings": findings})
    assert result["dictionary_risk"] == "HIGH"
    assert result["compliance"] == "FAIL"


def test_policy_min_length_override() -> None:
    cfg = PolicyConfig(min_length=8)
    result = evaluate_policy("abcdefgh", 80, {"findings": []}, config=cfg)
    assert result["compliance"] == "PASS"
