"""CSV ingestion supporting common password-manager export formats."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CredentialEntry:
    """A single account record loaded from a password-manager export."""
    label: str
    username: str
    password: str
    url: str = ""


# Column aliases used by common password managers.
NAME_COLUMNS = ("name", "title", "site", "label")
URL_COLUMNS = ("url", "website", "uri", "domain")
USERNAME_COLUMNS = ("username", "user", "login", "email")
PASSWORD_COLUMNS = ("password", "pwd", "pass")


def _pick(row: dict[str, str], options: tuple[str, ...]) -> str:
    for key in row.keys():
        if key.strip().lower() in options:
            return (row[key] or "").strip()
    return ""


def load_credentials(path: str | Path) -> list[CredentialEntry]:
    """Load credentials from a CSV file.

    Supports exports from Bitwarden, 1Password, LastPass, Chrome, Firefox, and
    other tools that use any of the common column names.

    Empty passwords are skipped.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")

    entries: list[CredentialEntry] = []
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            return []

        for idx, row in enumerate(reader, start=2):  # row 1 is the header
            password = _pick(row, PASSWORD_COLUMNS)
            if not password:
                continue
            name = _pick(row, NAME_COLUMNS) or _pick(row, URL_COLUMNS) or f"row {idx}"
            entries.append(
                CredentialEntry(
                    label=name,
                    username=_pick(row, USERNAME_COLUMNS),
                    password=password,
                    url=_pick(row, URL_COLUMNS),
                )
            )
    return entries
