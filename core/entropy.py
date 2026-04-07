"""Entropy calculation for password analysis."""

from __future__ import annotations

import logging
import math

from core.charset import detect_charset

LOGGER = logging.getLogger(__name__)


def calculate_entropy(
    password: str,
    *,
    precision: int | None = 2,
    charset_size: int | None = None,
) -> float:
    """Calculate entropy in bits.

    Formula:
        entropy = length * log2(character_pool_size)

    Args:
        password: Password candidate.
        precision: Number of decimal places. Use ``None`` to skip rounding.
        charset_size: Optional precomputed character pool size.

    Returns:
        Entropy estimate in bits.

    Raises:
        TypeError: If password is not a string or precision/charset_size is invalid.
        ValueError: If precision is negative.
    """

    if not isinstance(password, str):
        raise TypeError("password must be a string")

    if precision is not None:
        if not isinstance(precision, int):
            raise TypeError("precision must be an integer or None")
        if precision < 0:
            raise ValueError("precision must be >= 0")

    if charset_size is not None:
        if not isinstance(charset_size, int):
            raise TypeError("charset_size must be an integer or None")
        if charset_size < 0:
            raise ValueError("charset_size must be >= 0")

    if not password:
        return 0.0

    effective_charset_size = charset_size
    if effective_charset_size is None:
        effective_charset_size, _ = detect_charset(password)

    if effective_charset_size <= 0:
        return 0.0

    entropy = len(password) * math.log2(effective_charset_size)

    LOGGER.debug(
        "Entropy calculated | length=%d | charset_size=%d | entropy=%.6f",
        len(password),
        effective_charset_size,
        entropy,
    )

    if precision is None:
        return entropy

    return round(entropy, precision)
