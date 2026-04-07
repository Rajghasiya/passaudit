"""
PassAudit Strength Module
-------------------------
Entropy classification plus composite scoring with policy.
"""

from __future__ import annotations

import math


def classify_strength(entropy: float) -> str:
    """Entropy-only strength label."""

    if not isinstance(entropy, (int, float)):
        raise TypeError("entropy must be numeric")

    entropy_value = float(entropy)

    if entropy_value < 0:
        raise ValueError("entropy must be >= 0")
    if not math.isfinite(entropy_value):
        raise ValueError("entropy must be finite")

    if entropy_value < 28:
        return "Weak"
    if entropy_value < 36:
        return "Medium"
    if entropy_value < 60:
        return "Strong"
    return "Very Strong"


def classify_composite(entropy: float, policy_total_score: float) -> str:
    """Classify using both entropy and policy score (0-100).

    Composite is the mean of capped entropy (0-100) and policy score (0-100).
    Thresholds: <40 Weak, <60 Medium, <80 Strong, else Very Strong.
    """

    if not isinstance(entropy, (int, float)):
        raise TypeError("entropy must be numeric")
    if not isinstance(policy_total_score, (int, float)):
        raise TypeError("policy_total_score must be numeric")

    entropy_value = float(entropy)
    if entropy_value < 0 or not math.isfinite(entropy_value):
        raise ValueError("entropy must be finite and >= 0")

    entropy_component = min(max(entropy_value, 0.0), 100.0)
    policy_component = min(max(float(policy_total_score), 0.0), 100.0)

    composite = (entropy_component + policy_component) / 2.0

    if composite < 40:
        return "Weak"
    if composite < 60:
        return "Medium"
    if composite < 80:
        return "Strong"
    return "Very Strong"
