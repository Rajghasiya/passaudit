"""PassAudit command-line entrypoint."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
from typing import Any

from attack.attack_simulator import simulate_attack
from core.charset import detect_charset
from core.cracktime import estimate_crack_time
from core.entropy import calculate_entropy
from core.logging_config import configure_logging
from core.policy import PolicyConfig, evaluate_policy
from core.strength import classify_composite, classify_strength

LOGGER = logging.getLogger(__name__)


def analyze_password(
    password: str,
    *,
    guesses_per_second: float = 1e9,
    policy_min_length: int | None = None,
) -> dict[str, Any]:
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    charset_size, sets_used = detect_charset(password)
    entropy_bits = calculate_entropy(password, precision=2, charset_size=charset_size)
    entropy_strength = classify_strength(entropy_bits)
    crack_time = estimate_crack_time(entropy_bits, guesses_per_second=guesses_per_second)
    attack_report = simulate_attack(password)

    policy_cfg = PolicyConfig(min_length=policy_min_length) if policy_min_length else PolicyConfig()
    policy = evaluate_policy(password, entropy_bits, attack_report, config=policy_cfg)
    strength = classify_composite(entropy_bits, policy["total_score"])

    return {
        "password_length": len(password),
        "charset_size": charset_size,
        "character_sets_used": sets_used,
        "entropy_bits": entropy_bits,
        "entropy_strength": entropy_strength,
        "strength": strength,
        "crack_time": crack_time,
        "attack_simulation": attack_report,
        "policy": policy,
    }


def format_text_report(report: dict[str, Any]) -> str:
    attack_report = report["attack_simulation"]
    policy = report["policy"]
    breach = attack_report.get("breach_status", {})

    breach_status = breach.get("status", "UNKNOWN")
    if breach_status == "FOUND":
        breach_label = "CRITICAL"
    elif breach_status == "NOT_FOUND":
        breach_label = "SAFE"
    elif breach_status == "DISABLED":
        breach_label = "DISABLED"
    else:
        breach_label = "UNKNOWN"

    lines = [
        "=== PassAudit Report ===",
        f"Password Length : {report['password_length']}",
        f"Charset Size    : {report['charset_size']}",
        f"Entropy         : {report['entropy_bits']} bits",
        f"Entropy Strength: {report['entropy_strength']}",
        f"Password Strength: {report['strength']}",
        f"NIST Compliance : {policy['compliance']}",
        f"Password Breach Status: {breach_label}",
    ]

    if breach_status == "FOUND":
        lines.append(f"Breach Count (HIBP): {breach.get('count')}")
    if breach.get("error"):
        lines.append(f"HIBP Check Error: {breach['error']}")

    lines.extend(
        [
            "",
            "Character Sets Used:",
            (
                "  - " + ", ".join(report["character_sets_used"])
                if report["character_sets_used"]
                else "  - None"
            ),
            "",
            "Estimated Crack Time:",
            f"  - Seconds: {report['crack_time']['seconds']}",
            f"  - Minutes: {report['crack_time']['minutes']}",
            f"  - Hours  : {report['crack_time']['hours']}",
            f"  - Days   : {report['crack_time']['days']}",
            f"  - Years  : {report['crack_time']['years']}",
            "",
            "Issues:",
        ]
    )

    if policy["warnings"]:
        for warn in policy["warnings"]:
            lines.append(f"  - {warn}")
    else:
        lines.append("  - None")

    lines.append("")
    lines.append("Suggestions:")
    if policy["suggestions"]:
        for sug in policy["suggestions"]:
            lines.append(f"  - {sug}")
    else:
        lines.append("  - None")

    lines.append("")
    lines.append("Attack Simulation:")
    lines.append(f"  - Risk Score: {attack_report['score']} / 100")
    lines.append(f"  - Risk Level: {attack_report['risk_level']}")
    lines.append("  - Likely Attack Vectors:")

    for attack_name in attack_report["attacks"]:
        lines.append(f"    * {attack_name}")

    lines.append("  - Findings:")
    for finding in attack_report["findings"]:
        lines.append(
            (
                "    * "
                f"{finding['attack']}: {finding['reason']} "
                f"(weight={finding['weight']}, severity={finding.get('severity')})"
            )
        )

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passaudit",
        description="Analyze password strength and attack exposure.",
    )
    parser.add_argument(
        "password",
        nargs="?",
        help="Password to analyze. If omitted, a hidden prompt is used.",
    )
    parser.add_argument(
        "--guesses-per-second",
        type=float,
        default=1e9,
        help="Attacker guess rate used for crack-time estimation (default: 1e9).",
    )
    parser.add_argument(
        "--policy-min-length",
        type=int,
        default=None,
        help="Override minimum length for policy evaluation (default 8, prefer 12).",
    )
    parser.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable DEBUG logging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    configure_logging("DEBUG" if args.debug else "INFO")

    if args.guesses_per_second <= 0:
        parser.error("--guesses-per-second must be > 0")
    if args.policy_min_length is not None and args.policy_min_length < 4:
        parser.error("--policy-min-length must be >= 4")

    password = args.password
    if password is None:
        password = getpass.getpass("Enter password to analyze: ")

    try:
        report = analyze_password(
            password,
            guesses_per_second=args.guesses_per_second,
            policy_min_length=args.policy_min_length,
        )
    except (TypeError, ValueError) as exc:
        LOGGER.error("Analysis failed: %s", exc)
        return 2
    except KeyboardInterrupt:
        LOGGER.info("Analysis interrupted by user.")
        return 130

    if args.output == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text_report(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
