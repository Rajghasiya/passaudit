"""HaveIBeenPwned k-anonymity breach checking."""

from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request
from typing import Final

HIBP_RANGE_URL: Final[str] = "https://api.pwnedpasswords.com/range/{}"
USER_AGENT: Final[str] = "PassAudit/1.0 (k-anonymity password check)"


def check_password_breach(password: str, timeout: float = 2.0) -> dict[str, object]:
    """Check password against HIBP using k-anonymity.

    Returns dict: {status: FOUND|NOT_FOUND|UNKNOWN|DISABLED, count, error}
    """

    if not isinstance(password, str):
        raise TypeError("password must be a string")

    if password == "":
        return {"status": "UNKNOWN", "count": None, "error": "empty password"}

    if os.getenv("PASSAUDIT_DISABLE_HIBP"):
        return {"status": "DISABLED", "count": None, "error": None}

    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    url = HIBP_RANGE_URL.format(prefix)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("ascii", errors="ignore")
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        return {"status": "UNKNOWN", "count": None, "error": str(exc)}

    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) != 2:
            continue
        candidate_suffix, count_str = parts
        if candidate_suffix.upper() == suffix:
            try:
                count_val = int(count_str)
            except ValueError:
                count_val = None
            return {"status": "FOUND", "count": count_val, "error": None}

    return {"status": "NOT_FOUND", "count": 0, "error": None}
