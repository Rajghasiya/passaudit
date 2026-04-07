"""OWASP-inspired policy evaluation for PassAudit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

SEVERITY_ORDER: Final[list[str]] = ["LOW", "MEDIUM", "HIGH"]


def _severity_rank(label: str) -> int:
    try:
        return SEVERITY_ORDER.index(label)
    except ValueError:
        return 0


@dataclass(frozen=True)
class PolicyConfig:
    min_length: int = 8  # NIST minimum
    preferred_length: int = 12  # NIST recommended
    max_length_warn: int | None = None
    length_scores: dict[str, int] = field(
        default_factory=lambda: {
            "short": 10,
            "meets": 40,
            "long": 45,
        }
    )
    entropy_thresholds: dict[str, float] = field(
        default_factory=lambda: {
            "very_strong": 80.0,
            "strong": 60.0,
            "medium": 36.0,
        }
    )
    entropy_scores: dict[str, int] = field(
        default_factory=lambda: {
            "very_strong": 30,
            "strong": 24,
            "medium": 16,
            "low": 8,
        }
    )
    pattern_penalties: dict[str, int] = field(
        default_factory=lambda: {
            "HIGH": 20,
            "MEDIUM": 12,
            "LOW": 6,
            "NONE": 0,
        }
    )
    dictionary_penalties: dict[str, int] = field(
        default_factory=lambda: {
            "HIGH": 20,
            "MEDIUM": 14,
            "LOW": 8,
            "NONE": 0,
        }
    )
    pass_threshold: int = 60


def _entropy_score(entropy: float, cfg: PolicyConfig) -> int:
    if entropy >= cfg.entropy_thresholds["very_strong"]:
        return cfg.entropy_scores["very_strong"]
    if entropy >= cfg.entropy_thresholds["strong"]:
        return cfg.entropy_scores["strong"]
    if entropy >= cfg.entropy_thresholds["medium"]:
        return cfg.entropy_scores["medium"]
    return cfg.entropy_scores["low"]


def _length_score(length: int, cfg: PolicyConfig) -> tuple[int, list[str]]:
    warnings: list[str] = []
    preferred = max(cfg.preferred_length, cfg.min_length + 4)
    very_long = max(preferred + 6, cfg.min_length * 2)

    if length >= very_long:
        return cfg.length_scores.get("long", 45), warnings
    if length >= preferred:
        return cfg.length_scores.get("meets", 40), warnings
    if length >= cfg.min_length:
        warnings.append(f"Consider length {preferred}+ per NIST usability guidance")
        return cfg.length_scores.get("meets", 40), warnings

    warnings.append(f"Too short (min {cfg.min_length})")
    return cfg.length_scores.get("short", 10), warnings


def _classify_severity(weight: int | None) -> str:
    if weight is None or weight <= 0:
        return "NONE"
    if weight >= 45:
        return "HIGH"
    if weight >= 25:
        return "MEDIUM"
    return "LOW"


def evaluate_policy(
    password: str,
    entropy: float,
    attack_report: dict[str, object],
    config: PolicyConfig | None = None,
) -> dict[str, object]:
    cfg = config or PolicyConfig()

    length = len(password)
    length_score, length_warnings = _length_score(length, cfg)
    entropy_score = _entropy_score(entropy, cfg)

    findings = attack_report.get("findings", []) if isinstance(attack_report, dict) else []
    dict_weight = None
    pattern_weight = None
    for finding in findings:
        attack = finding.get("attack")
        weight = finding.get("weight")
        if attack == "Dictionary Attack":
            dict_weight = max(dict_weight or 0, weight or 0)
        else:
            pattern_weight = max(pattern_weight or 0, weight or 0)

    dict_severity = _classify_severity(dict_weight)
    pattern_severity = _classify_severity(pattern_weight)

    pattern_penalty = cfg.pattern_penalties.get(pattern_severity, cfg.pattern_penalties["NONE"])
    dictionary_penalty = cfg.dictionary_penalties.get(dict_severity, cfg.dictionary_penalties["NONE"])

    total_score = max(
        0,
        length_score + entropy_score - pattern_penalty - dictionary_penalty,
    )
    compliance = "PASS" if total_score >= cfg.pass_threshold else "FAIL"

    warnings: list[str] = []
    warnings.extend(length_warnings)
    if dict_severity in ("HIGH", "MEDIUM"):
        warnings.append("Contains common or dictionary pattern")
    if pattern_severity in ("HIGH", "MEDIUM"):
        warnings.append("Predictable structure or pattern detected")
    if entropy_score <= cfg.entropy_scores["medium"]:
        warnings.append("Low entropy for modern attack speeds")

    suggestions: list[str] = []
    if length < cfg.min_length:
        suggestions.append(f"Increase length (NIST >= {cfg.min_length}, prefer {cfg.preferred_length}+)")
    elif length < cfg.preferred_length:
        suggestions.append(f"Prefer {cfg.preferred_length}+ characters (passphrases over complexity)")
    if entropy_score <= cfg.entropy_scores["medium"]:
        suggestions.append("Use 3-5 random words; avoid predictable structures")
    if dict_severity != "NONE":
        suggestions.append("Avoid common words or leaked patterns; replace with uncommon phrases")
    if pattern_severity != "NONE":
        suggestions.append("Avoid keyboard sequences, repeated chars, and simple suffixes")

    return {
        "length_score": length_score,
        "entropy_score": entropy_score,
        "pattern_risk": pattern_severity,
        "dictionary_risk": dict_severity,
        "pattern_penalty": pattern_penalty,
        "dictionary_penalty": dictionary_penalty,
        "total_score": total_score,
        "compliance": compliance,
        "warnings": warnings,
        "suggestions": suggestions,
    }
