"""Character-set detection for password analysis."""

from __future__ import annotations

import logging
import string
from typing import Final

LOGGER = logging.getLogger(__name__)

_CHARSET_RULES: Final[tuple[tuple[str, str], ...]] = (
    ("Lowercase", string.ascii_lowercase),
    ("Uppercase", string.ascii_uppercase),
    ("Numbers", string.digits),
    ("Symbols", string.punctuation),
)


# Pre-build lookup sets for O(1) membership checks.
_CHARSET_LOOKUPS: Final[tuple[tuple[str, set[str]], ...]] = tuple(
    (name, set(characters)) for name, characters in _CHARSET_RULES
)


def detect_charset(password: str) -> tuple[int, list[str]]:
    """Return effective character pool size and detected character set labels.

    Args:
        password: Password candidate to analyze.

    Returns:
        (charset_size, sets_used)

    Raises:
        TypeError: If password is not a string.
    """

    if not isinstance(password, str):
        raise TypeError("password must be a string")

    if not password:
        return 0, []

    password_chars = set(password)
    charset_size = 0
    sets_used: list[str] = []

    for name, lookup in _CHARSET_LOOKUPS:
        if password_chars & lookup:
            charset_size += len(lookup)
            sets_used.append(name)

    LOGGER.debug(
        "Charset detection complete | length=%d | charset_size=%d | sets=%s",
        len(password),
        charset_size,
        sets_used,
    )

    return charset_size, sets_used
