"""Composite security scoring (0-100, A-F grade)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from .strength_analyzer import StrengthReport


@dataclass(frozen=True)
class SecurityScore:
    score: int
    grade: str
    reasons: tuple[str, ...]


# Penalty weights (tuned by feel; adjust to taste).
PENALTY_VERY_WEAK: Final[int] = 50
PENALTY_WEAK: Final[int] = 35
PENALTY_REASONABLE: Final[int] = 15
PENALTY_STRONG: Final[int] = 5
PENALTY_BREACHED: Final[int] = 40
PENALTY_COMMON: Final[int] = 25
PENALTY_REUSED: Final[int] = 20
PENALTY_PER_SIMILAR: Final[int] = 5
PENALTY_SIMILAR_CAP: Final[int] = 15


def _grade(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def score_password(
    strength: StrengthReport,
    breach_count: int,
    *,
    is_reused: bool = False,
    similar_pair_count: int = 0,
) -> SecurityScore:
    """Compute a 0-100 security score for a single password.

    Higher is better.
    """
    score = 100
    reasons: list[str] = []

    rating = strength.rating
    if rating == "Very Weak":
        score -= PENALTY_VERY_WEAK
        reasons.append(f"very weak entropy ({strength.entropy_bits:.1f} bits)")
    elif rating == "Weak":
        score -= PENALTY_WEAK
        reasons.append(f"weak entropy ({strength.entropy_bits:.1f} bits)")
    elif rating == "Reasonable":
        score -= PENALTY_REASONABLE
        reasons.append(f"only reasonable entropy ({strength.entropy_bits:.1f} bits)")
    elif rating == "Strong":
        score -= PENALTY_STRONG

    if strength.is_common:
        score -= PENALTY_COMMON
        reasons.append("appears on the common-password list")

    if breach_count > 0:
        score -= PENALTY_BREACHED
        reasons.append(f"seen in {breach_count:,} known breach record(s)")

    if is_reused:
        score -= PENALTY_REUSED
        reasons.append("reused across multiple accounts")

    if similar_pair_count > 0:
        penalty = min(PENALTY_PER_SIMILAR * similar_pair_count, PENALTY_SIMILAR_CAP)
        score -= penalty
        reasons.append(
            f"variant of {similar_pair_count} other password(s) you use"
        )

    score = max(0, min(100, score))
    return SecurityScore(score=score, grade=_grade(score), reasons=tuple(reasons))
