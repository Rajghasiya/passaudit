"""Attack-surface simulation for password candidates (hashcat-inspired, data-driven)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from functools import lru_cache
import logging
import os
from pathlib import Path
import re
from typing import Final

from core.breach_check import check_password_breach

LOGGER = logging.getLogger(__name__)

# Preferred dictionary sources (compatible with SecLists installs).
DEFAULT_SECLISTS_PATHS: Final[tuple[str, ...]] = (
    "/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt",
    "/usr/share/wordlists/SecLists/Passwords/Common-Credentials/10k-most-common.txt",
    "/usr/share/wordlists/seclists/Passwords/Common-Credentials/10k-most-common.txt",
    "/usr/share/seclists/Passwords/Common-Credentials/Pwdb_top-10000.txt",
    "/usr/share/seclists/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt",
)

# Built-in fallback to avoid brittle hard failures without SecLists.
FALLBACK_COMMON_PASSWORDS: Final[tuple[str, ...]] = (
    "password",
    "123456",
    "123456789",
    "qwerty",
    "abc123",
    "password1",
    "admin",
    "welcome",
    "user",
    "login",
    "letmein",
    "guest",
    "root",
    "default",
    "monkey",
    "dragon",
)

# Common base words used for rapid detection even if not in ranked list.
COMMON_BASE_WORDS: Final[set[str]] = {
    "password",
    "admin",
    "welcome",
    "user",
    "login",
    "root",
    "guest",
    "default",
    "test",
    "qwerty",
    "letmein",
}

LEET_TRANSLATION_TABLE: Final[dict[int, str]] = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "$": "s",
        "7": "t",
        "!": "i",
        "8": "b",
        "2": "z",
        "6": "g",
        "9": "g",
    }
)

COMMON_SUFFIXES: Final[tuple[str, ...]] = (
    "!",
    "@",
    "!!",
    "123",
    "1234",
    "12345",
    "2023",
    "2024",
    "2025",
    "1",
    "01",
    "!1",
    "1!",
    "!@",
)

COMMON_PREFIXES: Final[tuple[str, ...]] = (
    "@",
    "#",
    "$",
    "1",
    "01",
    "123",
    "2023",
    "2024",
    "2025",
)

KEYBOARD_ROWS: Final[tuple[str, ...]] = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

YEAR_RE: Final[re.Pattern[str]] = re.compile(r"(?:19\d{2}|20\d{2})")
DATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:0?[1-9]|[12][0-9]|3[01])[\-/._](?:0?[1-9]|1[0-2])[\-/._](?:19\d{2}|20\d{2}|\d{2})"
)
WORD_YEAR_RE: Final[re.Pattern[str]] = re.compile(r"([a-zA-Z]{3,})(19\d{2}|20\d{2})")
WORD_DIGITS_RE: Final[re.Pattern[str]] = re.compile(r"([a-zA-Z]{3,})(\d{2,6})")
WORD_SYMBOL_RE: Final[re.Pattern[str]] = re.compile(r"([a-zA-Z]{3,})([^a-zA-Z0-9]{1,3})")


@dataclass(frozen=True)
class AttackSignal:
    attack: str
    reason: str
    weight: int
    evidence: str | None = None
    severity: str | None = None


@dataclass(frozen=True)
class AttackPlanStep:
    attack: str
    probability: float
    reason: str


@dataclass(frozen=True)
class DictionaryMatch:
    token: str
    rank: int
    normalized: bool


DEFAULT_ATTACK_PRIORS: Final[dict[str, float]] = {
    "dictionary": 0.5,
    "hybrid": 0.35,
    "brute": 0.15,
}

SEVERITY_THRESHOLDS: Final[tuple[tuple[int, str], ...]] = (
    (45, "HIGH"),
    (25, "MEDIUM"),
    (1, "LOW"),
)


@lru_cache(maxsize=1)
def _load_ranked_dictionary() -> dict[str, int]:
    max_words_env = os.getenv("PASSAUDIT_WORDLIST_MAX", "100000")
    try:
        max_words = max(1000, int(max_words_env))
    except ValueError:
        max_words = 100000

    candidate_paths: list[Path] = []
    env_path = os.getenv("PASSAUDIT_WORDLIST_PATH")
    if env_path:
        candidate_paths.append(Path(env_path).expanduser())
    candidate_paths.extend(Path(p) for p in DEFAULT_SECLISTS_PATHS)

    for path in candidate_paths:
        if not path.is_file():
            continue
        try:
            ranked: dict[str, int] = {}
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                for index, line in enumerate(handle, start=1):
                    word = line.strip().lower()
                    if not word:
                        continue
                    if word not in ranked:
                        ranked[word] = index
                    if len(ranked) >= max_words:
                        break
            if ranked:
                LOGGER.info("Loaded dictionary from %s (%d entries)", str(path), len(ranked))
                return ranked
        except OSError as exc:
            LOGGER.warning("Failed reading dictionary %s: %s", str(path), exc)

    fallback = {word: rank for rank, word in enumerate(FALLBACK_COMMON_PASSWORDS, start=1)}
    LOGGER.warning(
        "SecLists dictionary not found; using fallback dictionary (%d entries).",
        len(fallback),
    )
    return fallback


def _severity_from_weight(weight: int) -> str:
    for threshold, label in SEVERITY_THRESHOLDS:
        if weight >= threshold:
            return label
    return "LOW"


def _normalize_l33t(text: str) -> str:
    return text.lower().translate(LEET_TRANSLATION_TABLE)


def _alnum_only(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text)


def _find_dictionary_match(password: str, ranked_dict: dict[str, int]) -> DictionaryMatch | None:
    direct = password.lower()
    if direct in ranked_dict:
        return DictionaryMatch(token=direct, rank=ranked_dict[direct], normalized=False)

    normalized = _alnum_only(_normalize_l33t(password))
    if normalized and normalized in ranked_dict:
        return DictionaryMatch(token=normalized, rank=ranked_dict[normalized], normalized=True)

    # quick base-word hit when not ranked
    if direct in COMMON_BASE_WORDS:
        return DictionaryMatch(token=direct, rank=len(ranked_dict) + 1, normalized=False)
    if normalized in COMMON_BASE_WORDS:
        return DictionaryMatch(token=normalized, rank=len(ranked_dict) + 1, normalized=True)
    return None


def _find_dictionary_components(password: str, ranked_dict: dict[str, int]) -> list[DictionaryMatch]:
    candidates: list[DictionaryMatch] = []
    lower = password.lower()
    normalized = _alnum_only(_normalize_l33t(password))
    token_patterns = [lower, normalized]
    seen: set[tuple[str, bool]] = set()

    for idx, text in enumerate(token_patterns):
        normalized_mode = idx == 1
        if len(text) < 4:
            continue
        for start in range(len(text)):
            for end in range(start + 4, min(len(text), start + 18) + 1):
                token = text[start:end]
                key = (token, normalized_mode)
                if key in seen:
                    continue
                seen.add(key)
                if token in COMMON_BASE_WORDS:
                    rank = len(ranked_dict) + 1
                else:
                    rank = ranked_dict.get(token)
                if rank is None:
                    continue
                candidates.append(DictionaryMatch(token=token, rank=rank, normalized=normalized_mode))

    candidates.sort(key=lambda m: (m.rank, -len(m.token), m.token))
    deduped: list[DictionaryMatch] = []
    used: set[str] = set()
    for match in candidates:
        if match.token in used:
            continue
        used.add(match.token)
        deduped.append(match)
        if len(deduped) >= 5:
            break
    return deduped


def _find_keyboard_runs(password: str, *, min_run: int = 4) -> list[str]:
    text = password.lower()
    runs: set[str] = set()
    for row in KEYBOARD_ROWS:
        for candidate in (row, row[::-1]):
            for run_length in range(len(candidate), min_run - 1, -1):
                for start in range(0, len(candidate) - run_length + 1):
                    seg = candidate[start : start + run_length]
                    if seg in text:
                        runs.add(seg)
    return sorted(runs, key=lambda v: (-len(v), v))


def _find_sequential_runs(password: str, *, min_run: int = 4) -> list[str]:
    text = re.sub(r"[^a-zA-Z0-9]", "", password.lower())
    if len(text) < min_run:
        return []
    runs: set[str] = set()
    run_start = 0
    run_delta: int | None = None
    for index in range(1, len(text)):
        delta = ord(text[index]) - ord(text[index - 1])
        if run_delta is None:
            if delta in (1, -1):
                run_delta = delta
            else:
                run_start = index
            continue
        if delta == run_delta and delta in (1, -1):
            if index - run_start + 1 >= min_run:
                runs.add(text[run_start : index + 1])
        elif delta in (1, -1):
            run_start = index - 1
            run_delta = delta
            if index - run_start + 1 >= min_run:
                runs.add(text[run_start : index + 1])
        else:
            run_start = index
            run_delta = None
    return sorted(runs, key=lambda v: (-len(v), v))


def _find_repeated_char(password: str, *, min_repeats: int = 3) -> str | None:
    match = re.search(rf"(.)\1{{{min_repeats - 1},}}", password)
    return match.group(0) if match else None


def _find_repeated_chunk(password: str) -> str | None:
    match = re.search(r"(.{2,6})\1+", password.lower())
    return match.group(0) if match else None


def _has_year_or_date(password: str) -> tuple[str | None, str | None]:
    year_match = YEAR_RE.search(password)
    date_match = DATE_RE.search(password)
    return (
        year_match.group(0) if year_match else None,
        date_match.group(0) if date_match else None,
    )


def _character_class_count(password: str) -> int:
    classes = 0
    if any(c.islower() for c in password):
        classes += 1
    if any(c.isupper() for c in password):
        classes += 1
    if any(c.isdigit() for c in password):
        classes += 1
    if any(not c.isalnum() for c in password):
        classes += 1
    return classes


def _prefix_match(password: str) -> str | None:
    lower = password.lower()
    for prefix in COMMON_PREFIXES:
        if lower.startswith(prefix.lower()):
            return prefix
    return None


def _suffix_match(password: str) -> str | None:
    lower = password.lower()
    for suffix in COMMON_SUFFIXES:
        if lower.endswith(suffix.lower()):
            return suffix
    return None


def _dictionary_weight(rank: int) -> int:
    if rank <= 10:
        return 62
    if rank <= 100:
        return 52
    if rank <= 1000:
        return 44
    if rank <= 10_000:
        return 34
    return 24


def _risk_level(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def _normalize_priors(priors: dict[str, float]) -> dict[str, float]:
    total = sum(priors.values())
    if total <= 0:
        raise ValueError("attack priors must sum to > 0")
    return {k: v / total for k, v in priors.items()}


def _add_signal(signals: list[AttackSignal], attack: str, reason: str, weight: int, evidence: str | None) -> None:
    severity = _severity_from_weight(weight)
    signals.append(
        AttackSignal(
            attack=attack,
            reason=reason,
            weight=max(1, min(weight, 100)),
            evidence=evidence,
            severity=severity,
        )
    )


def simulate_attack(password: str) -> dict[str, object]:
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    if password == "":
        return {
            "attacks": ["Empty Password"],
            "score": 100,
            "risk_level": "Critical",
            "findings": [
                {
                    "attack": "Empty Password",
                    "reason": "No characters present; immediate compromise risk.",
                    "weight": 100,
                    "evidence": None,
                    "severity": "HIGH",
                }
            ],
            "attack_plan": [
                {"attack": "Empty Password", "probability": 1.0, "reason": "trivial"}
            ],
            "breach_status": {"status": "UNKNOWN", "count": None, "error": "empty password"},
        }

    breach = check_password_breach(password)

    ranked_dict = _load_ranked_dictionary()
    priors = _normalize_priors(DEFAULT_ATTACK_PRIORS)
    signals: list[AttackSignal] = []

    length = len(password)
    if length < 8:
        _add_signal(signals, "Brute Force Attack", "Length below 8, tiny search space.", 28, str(length))
    elif length < 12:
        _add_signal(signals, "Brute Force Attack", "Length below 12, reduced resistance.", 14, str(length))

    char_classes = _character_class_count(password)
    if char_classes <= 1:
        _add_signal(
            signals,
            "Low Diversity Attack",
            "Only one character class detected; rule-based search tightens quickly.",
            18,
            f"classes={char_classes}",
        )

    if password.isdigit():
        _add_signal(
            signals,
            "Numeric-only Attack",
            "Numeric-only passwords are heavily optimized in cracking rulesets.",
            24,
            "digits_only",
        )

    prefix = _prefix_match(password)
    if prefix:
        _add_signal(
            signals,
            "Predictable Prefix",
            f"Common prefix '{prefix}' detected; rule sets try this early.",
            30,
            prefix,
        )

    suffix = _suffix_match(password)
    if suffix:
        _add_signal(
            signals,
            "Predictable Suffix",
            f"Common suffix '{suffix}' detected; rule sets try this early.",
            30,
            suffix,
        )

    full_dict_match = _find_dictionary_match(password, ranked_dict)
    dict_components = _find_dictionary_components(password, ranked_dict)

    if full_dict_match is not None:
        dict_weight = _dictionary_weight(full_dict_match.rank)
        transform = "normalized" if full_dict_match.normalized else "direct"
        _add_signal(
            signals,
            "Dictionary Attack",
            f"Resolves to dictionary entry rank={full_dict_match.rank} ({transform}).",
            dict_weight,
            full_dict_match.token,
        )
    elif dict_components:
        top = dict_components[0]
        component_names = ", ".join(match.token for match in dict_components[:3])
        component_weight = 22
        if top.rank <= 100:
            component_weight = 36
        elif top.rank <= 1000:
            component_weight = 30
        elif top.rank <= 10_000:
            component_weight = 26
        _add_signal(
            signals,
            "Dictionary Attack",
            f"Contains dictionary components ({component_names}).",
            component_weight,
            f"top_rank={top.rank}",
        )

    keyboard_runs = _find_keyboard_runs(password)
    if keyboard_runs:
        strongest = keyboard_runs[0]
        weight = 22 if len(strongest) < 6 else 30
        _add_signal(
            signals,
            "Keyboard Pattern Attack",
            f"Keyboard-adjacent sequence '{strongest}'.",
            weight,
            strongest,
        )

    sequences = _find_sequential_runs(password)
    if sequences:
        strongest = sequences[0]
        weight = 18 if len(strongest) < 6 else 24
        _add_signal(
            signals,
            "Sequential Pattern Attack",
            f"Sequential run '{strongest}'.",
            weight,
            strongest,
        )

    repeated_char = _find_repeated_char(password)
    if repeated_char:
        _add_signal(
            signals,
            "Repeated Character Attack",
            f"Repeated character block '{repeated_char}'.",
            16,
            repeated_char,
        )

    repeated_chunk = _find_repeated_chunk(password)
    if repeated_chunk and repeated_chunk != repeated_char:
        _add_signal(
            signals,
            "Repeated Pattern Attack",
            f"Repeated chunk '{repeated_chunk}'.",
            14,
            repeated_chunk,
        )

    year_value, date_value = _has_year_or_date(password)
    if year_value:
        _add_signal(
            signals,
            "Date Pattern Attack",
            f"Year-like token '{year_value}' present.",
            8,
            year_value,
        )
    if date_value:
        _add_signal(
            signals,
            "Date Pattern Attack",
            f"Date-like token '{date_value}'.",
            10,
            date_value,
        )

    # Hybrid/intelligence patterns
    word_year = WORD_YEAR_RE.search(password)
    if word_year:
        _add_signal(
            signals,
            "Hybrid Attack",
            f"Word+year pattern '{word_year.group(0)}'.",
            52,
            word_year.group(0),
        )

    word_digits = WORD_DIGITS_RE.search(password)
    if word_digits:
        weight = 52 if len(word_digits.group(2)) >= 3 else 36
        _add_signal(
            signals,
            "Hybrid Attack",
            f"Word+digits pattern '{word_digits.group(0)}'.",
            weight,
            word_digits.group(0),
        )

    word_symbol = WORD_SYMBOL_RE.search(password)
    if word_symbol:
        _add_signal(
            signals,
            "Hybrid Attack",
            f"Word+symbol pattern '{word_symbol.group(0)}'.",
            30,
            word_symbol.group(0),
        )

    has_letters = any(ch.isalpha() for ch in password)
    has_digits = any(ch.isdigit() for ch in password)
    has_symbols = any(not ch.isalnum() for ch in password)
    has_dict_material = full_dict_match is not None or bool(dict_components)

    if has_dict_material and has_letters and (has_digits or has_symbols):
        _add_signal(
            signals,
            "Hybrid Attack",
            "Dictionary base with numeric/symbol mutations; rule-based hybrid applies.",
            42,
            "dict+mask",
        )

    if breach.get("status") == "FOUND":
        _add_signal(
            signals,
            "Breach Detected",
            "Password appears in public breach data (HIBP).",
            100,
            evidence=str(breach.get("count")),
        )

    if not signals:
        _add_signal(
            signals,
            "Advanced Brute Force",
            "No low-cost structural weakness detected; brute-force dominates.",
            8,
            None,
        )

    deduped: dict[tuple[str, str], AttackSignal] = {}
    for signal in signals:
        key = (signal.attack, signal.evidence or "")
        existing = deduped.get(key)
        if existing is None or signal.weight > existing.weight:
            deduped[key] = signal

    sorted_signals = sorted(
        deduped.values(), key=lambda s: (-s.weight, s.attack, s.evidence or "")
    )

    score = min(sum(s.weight for s in sorted_signals), 100)
    risk_level = _risk_level(score)

    findings = [asdict(s) for s in sorted_signals]
    attacks = list(dict.fromkeys(s.attack for s in sorted_signals))

    pri = priors.copy()
    dict_presence = any(s.attack == "Dictionary Attack" for s in sorted_signals)
    hybrid_presence = any(s.attack == "Hybrid Attack" for s in sorted_signals)

    if dict_presence:
        pri["dictionary"] *= 1.3
        pri["hybrid"] *= 1.1
    if hybrid_presence:
        pri["hybrid"] *= 1.3
    pri = _normalize_priors(pri)

    attack_plan = [
        AttackPlanStep(
            attack="Dictionary Attack",
            probability=pri.get("dictionary", 0.0),
            reason="Dictionary evidence present; attacker starts here." if dict_presence else "Common passwords tried early.",
        ),
        AttackPlanStep(
            attack="Hybrid Attack",
            probability=pri.get("hybrid", 0.0),
            reason="Word+mutation patterns detected; masks/rules next." if (hybrid_presence or dict_presence) else "Hybrid masks follow dictionary in real attacks.",
        ),
        AttackPlanStep(
            attack="Brute Force Attack",
            probability=pri.get("brute", 0.0),
            reason="Fallback exhaustive search after cheaper strategies.",
        ),
    ]

    attack_plan_dicts = [asdict(step) for step in attack_plan]

    result = {
        "attacks": attacks,
        "score": score,
        "risk_level": risk_level,
        "findings": findings,
        "attack_plan": attack_plan_dicts,
        "breach_status": breach,
    }

    LOGGER.debug(
        "Attack simulation complete | length=%d | score=%d | risk=%s | attacks=%s",
        len(password),
        score,
        risk_level,
        attacks,
    )

    return result
