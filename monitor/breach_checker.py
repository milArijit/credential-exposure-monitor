"""HaveIBeenPwned breach checking using k-anonymity.

The HIBP Passwords API never receives the full password or its full hash.
The tool hashes the password locally with SHA-1, sends only the first five
hex characters of the digest, and gets back a list of suffix:count pairs.
We then check locally whether our suffix is in that list.
"""

from __future__ import annotations

import hashlib
from typing import Final

import requests

HIBP_API: Final[str] = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT: Final[str] = "credential-exposure-monitor (github.com/yourusername/credential-exposure-monitor)"
TIMEOUT_SECONDS: Final[int] = 10


class BreachCheckError(Exception):
    """Raised when the HIBP API cannot be reached or returns an unexpected response."""


def check_password_breach(password: str) -> int:
    """Return the number of times a password has been seen in HIBP breaches.

    Returns 0 if the password has never been seen.

    Raises BreachCheckError on network or API issues.
    """
    if not password:
        raise ValueError("password must be a non-empty string")

    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        response = requests.get(
            HIBP_API.format(prefix=prefix),
            headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
            timeout=TIMEOUT_SECONDS,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise BreachCheckError(f"failed to reach HIBP API: {exc}") from exc

    for line in response.text.splitlines():
        if ":" not in line:
            continue
        hash_suffix, count = line.split(":", 1)
        if hash_suffix.strip() == suffix:
            try:
                return int(count.strip())
            except ValueError:
                return 0
    return 0
