"""Password strength analysis based on entropy and character composition."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Final

# Common weak passwords seen across many breaches.
# Not exhaustive; used as a fast pre-filter.
COMMON_WEAK: Final[frozenset[str]] = frozenset(
    {
        "password", "password1", "password123",
        "123456", "12345678", "123456789", "1234567890",
        "qwerty", "qwerty123", "letmein", "welcome",
        "admin", "administrator", "root", "guest",
        "iloveyou", "monkey", "dragon", "football",
        "abc123", "111111", "000000", "passw0rd",
    }
)


@dataclass(frozen=True)
class StrengthReport:
    length: int
    has_lower: bool
    has_upper: bool
    has_digit: bool
    has_symbol: bool
    charset_size: int
    entropy_bits: float
    rating: str
    is_common: bool

    @property
    def composition_score(self) -> int:
        """0-4 count of character classes used."""
        return sum([self.has_lower, self.has_upper, self.has_digit, self.has_symbol])


def analyze_strength(password: str) -> StrengthReport:
    """Analyse a password and return a structured strength report.

    Entropy is calculated as length * log2(charset_size), which assumes a
    uniformly random password drawn from the implied charset. Real-world
    passwords are not uniformly random, so this overestimates entropy for
    human-chosen passwords; the `is_common` flag and the breach check
    compensate for that.
    """
    if password is None:
        raise ValueError("password cannot be None")

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))

    charset_size = 0
    if has_lower:
        charset_size += 26
    if has_upper:
        charset_size += 26
    if has_digit:
        charset_size += 10
    if has_symbol:
        charset_size += 32  # rough approximation of printable symbols

    entropy_bits = length * math.log2(charset_size) if charset_size > 0 else 0.0

    is_common = password.lower() in COMMON_WEAK

    if is_common or entropy_bits < 28:
        rating = "Very Weak"
    elif entropy_bits < 36:
        rating = "Weak"
    elif entropy_bits < 60:
        rating = "Reasonable"
    elif entropy_bits < 128:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return StrengthReport(
        length=length,
        has_lower=has_lower,
        has_upper=has_upper,
        has_digit=has_digit,
        has_symbol=has_symbol,
        charset_size=charset_size,
        entropy_bits=entropy_bits,
        rating=rating,
        is_common=is_common,
    )
