import math

import pytest

from core.cracktime import (
    DEFAULT_ATTACK_PROFILES,
    DEFAULT_MODE_DISCOUNTS,
    calculate_crack_times,
    estimate_crack_time,
)


def test_cracktime_table_profiles_and_modes_distinct() -> None:
    entropy = 60
    table = calculate_crack_times(entropy)
    assert any(item.profile == "cpu" for item in table)
    assert any(item.profile == "gpu" for item in table)
    assert any(item.profile == "cluster" for item in table)
    assert any(item.mode == "brute" for item in table)
    assert any(item.mode == "dictionary" for item in table)
    assert any(item.mode == "hybrid" for item in table)


def test_mode_discount_reduces_time() -> None:
    entropy = 60
    brute = next(
        item for item in calculate_crack_times(entropy) if item.mode == "brute" and item.profile == "gpu"
    )
    hybrid = next(
        item for item in calculate_crack_times(entropy) if item.mode == "hybrid" and item.profile == "gpu"
    )
    assert hybrid.seconds_log10 < brute.seconds_log10
    assert hybrid.effective_entropy < brute.effective_entropy


def test_custom_profile_respected() -> None:
    entropy = 40
    slow = {"slow": 1e6}
    fast = {"fast": 1e9}
    slow_time = calculate_crack_times(entropy, profiles=slow)[0].seconds_log10
    fast_time = calculate_crack_times(entropy, profiles=fast)[0].seconds_log10
    assert slow_time > fast_time


def test_estimate_crack_time_backward_compatible() -> None:
    result = estimate_crack_time(60, guesses_per_second=1e9, mode="brute")
    expected_seconds_log10 = 60 * math.log10(2) - 9
    assert result["seconds_log10"] == pytest.approx(expected_seconds_log10, abs=1e-6)


def test_invalid_entropy_raises() -> None:
    with pytest.raises(ValueError):
        calculate_crack_times(-1)
