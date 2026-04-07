"""Hashcat-inspired crack-time estimation with profile/mode breakdowns."""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from typing import Final, Iterable

LOGGER = logging.getLogger(__name__)

LOG10_2: Final[float] = math.log10(2.0)

# Time unit divisors from seconds.
_TIME_DIVISORS: Final[dict[str, float]] = {
    "seconds": 1.0,
    "minutes": 60.0,
    "hours": 3600.0,
    "days": 86400.0,
    "years": 31557600.0,
}

# Representative hashcat-like guess rates (candidates/second).
DEFAULT_ATTACK_PROFILES: Final[dict[str, float]] = {
    "cpu": 1e8,          # single fast CPU hash (optimistic)
    "gpu": 1e10,         # modern GPU (e.g., 4090 class)
    "cluster": 1e12,     # multi-GPU cluster / cloud rig
}

# Mode-specific entropy discounts (bits) approximating search-space reductions
# versus pure brute force. These are conservative, configurable constants.
DEFAULT_MODE_DISCOUNTS: Final[dict[str, float]] = {
    "brute": 0.0,         # full entropy
    "dictionary": 14.0,   # common-wordlists reduce space ~2^14
    "hybrid": 8.0,        # wordlist + masks reduce space ~2^8 vs brute
}


@dataclass(frozen=True)
class CrackEstimate:
    profile: str
    mode: str
    guesses_per_second: float
    effective_entropy: float
    seconds_log10: float
    formatted: dict[str, str]


def _validate_profile_speeds(profile_speeds: dict[str, float]) -> dict[str, float]:
    validated: dict[str, float] = {}
    for name, rate in profile_speeds.items():
        if not isinstance(rate, (int, float)):
            raise TypeError(f"guess rate for profile '{name}' must be numeric")
        if rate <= 0 or not math.isfinite(rate):
            raise ValueError(f"guess rate for profile '{name}' must be finite and > 0")
        validated[name] = float(rate)
    if not validated:
        raise ValueError("at least one attack profile is required")
    return validated


def _validate_mode_discounts(mode_discounts: dict[str, float]) -> dict[str, float]:
    validated: dict[str, float] = {}
    for mode, discount in mode_discounts.items():
        if not isinstance(discount, (int, float)):
            raise TypeError(f"entropy discount for mode '{mode}' must be numeric")
        if discount < 0 or not math.isfinite(discount):
            raise ValueError(f"entropy discount for mode '{mode}' must be finite and >= 0")
        validated[mode] = float(discount)
    if not validated:
        raise ValueError("at least one attack mode is required")
    return validated


def _format_log10_value(log10_value: float) -> str:
    """Format a base-10 logarithmic value into human-readable decimal/scientific string."""

    if log10_value <= -6:
        return "0.00"
    if -3 <= log10_value < 12:
        value = 10 ** log10_value
        return f"{value:.2f}"
    exponent = int(math.floor(log10_value))
    mantissa = 10 ** (log10_value - exponent)
    sign = "+" if exponent >= 0 else ""
    return f"{mantissa:.2f}e{sign}{exponent}"


def _effective_entropy(entropy: float, mode: str, discounts: dict[str, float]) -> float:
    discount = discounts.get(mode, 0.0)
    return max(entropy - discount, 0.0)


def _seconds_log10(entropy_bits: float, guesses_per_second: float) -> float:
    return entropy_bits * LOG10_2 - math.log10(guesses_per_second)


def estimate_crack_time(
    entropy: float,
    *,
    guesses_per_second: float = DEFAULT_ATTACK_PROFILES["gpu"],
    mode: str = "brute",
    mode_discounts: dict[str, float] | None = None,
) -> dict[str, float | str]:
    """Estimate crack time for a single profile/mode pair (backward compatible).

    Returns dict with log-space values and formatted time units.
    """

    estimates = calculate_crack_times(
        entropy,
        profiles={"custom": guesses_per_second},
        modes=[mode],
        mode_discounts=mode_discounts,
    )
    result = estimates[0]
    return {
        "profile": result.profile,
        "mode": result.mode,
        "seconds_log10": round(result.seconds_log10, 6),
        **result.formatted,
    }


def calculate_crack_times(
    entropy: float,
    *,
    profiles: dict[str, float] | None = None,
    modes: Iterable[str] | None = None,
    mode_discounts: dict[str, float] | None = None,
) -> list[CrackEstimate]:
    """Return crack-time estimates across attack profiles and modes.

    - entropy: entropy in bits (>=0, finite)
    - profiles: mapping name -> guesses/sec (defaults to DEFAULT_ATTACK_PROFILES)
    - modes: iterable of mode names (defaults to keys of mode_discounts)
    - mode_discounts: mapping mode -> entropy discount (defaults to DEFAULT_MODE_DISCOUNTS)
    """

    if not isinstance(entropy, (int, float)):
        raise TypeError("entropy must be numeric")
    entropy_value = float(entropy)
    if entropy_value < 0 or not math.isfinite(entropy_value):
        raise ValueError("entropy must be finite and >= 0")

    profile_speeds = _validate_profile_speeds(profiles or DEFAULT_ATTACK_PROFILES)
    discounts = _validate_mode_discounts(mode_discounts or DEFAULT_MODE_DISCOUNTS)
    mode_list = list(modes) if modes is not None else list(discounts.keys())
    if not mode_list:
        raise ValueError("at least one attack mode must be specified")

    estimates: list[CrackEstimate] = []

    for mode in mode_list:
        effective_entropy = _effective_entropy(entropy_value, mode, discounts)
        for profile, rate in profile_speeds.items():
            seconds_log10 = _seconds_log10(effective_entropy, rate)
            formatted = {
                unit: _format_log10_value(seconds_log10 - math.log10(divisor))
                for unit, divisor in _TIME_DIVISORS.items()
            }
            estimates.append(
                CrackEstimate(
                    profile=profile,
                    mode=mode,
                    guesses_per_second=rate,
                    effective_entropy=round(effective_entropy, 4),
                    seconds_log10=seconds_log10,
                    formatted=formatted,
                )
            )

    estimates.sort(key=lambda e: (e.mode, e.profile))
    LOGGER.debug(
        "Crack-time table built | entropy=%.2f | modes=%s | profiles=%s",
        entropy_value,
        mode_list,
        list(profile_speeds.keys()),
    )

    return estimates
