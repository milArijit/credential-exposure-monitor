"""Password reuse detection: exact duplicates and near-duplicates."""

from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Iterable


@dataclass(frozen=True)
class DuplicateGroup:
    """A group of account labels sharing the exact same password."""
    labels: tuple[str, ...]

    @property
    def size(self) -> int:
        return len(self.labels)


@dataclass(frozen=True)
class SimilarPair:
    """A pair of accounts whose passwords are very similar but not identical.

    Similarity is a ratio in [0, 1] from difflib.SequenceMatcher.
    """
    label_a: str
    label_b: str
    similarity: float


@dataclass
class ReuseReport:
    duplicates: list[DuplicateGroup] = field(default_factory=list)
    similar_pairs: list[SimilarPair] = field(default_factory=list)

    @property
    def reused_label_count(self) -> int:
        return sum(group.size for group in self.duplicates)


def detect_duplicates(entries: dict[str, str]) -> list[DuplicateGroup]:
    """Find groups of labels sharing the exact same password."""
    buckets: dict[str, list[str]] = {}
    for label, pwd in entries.items():
        buckets.setdefault(pwd, []).append(label)
    return [
        DuplicateGroup(labels=tuple(labels))
        for labels in buckets.values()
        if len(labels) > 1
    ]


def detect_similar(
    entries: dict[str, str],
    threshold: float = 0.75,
) -> list[SimilarPair]:
    """Find pairs of labels with very similar (but not identical) passwords.

    Skips pairs that are exact duplicates (those are handled by detect_duplicates).
    """
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be between 0 and 1")

    items = list(entries.items())
    similar: list[SimilarPair] = []

    for i, (label_a, pwd_a) in enumerate(items):
        for label_b, pwd_b in items[i + 1 :]:
            if pwd_a == pwd_b:
                continue
            ratio = SequenceMatcher(None, pwd_a, pwd_b).ratio()
            if ratio >= threshold:
                similar.append(
                    SimilarPair(label_a=label_a, label_b=label_b, similarity=ratio)
                )

    similar.sort(key=lambda p: p.similarity, reverse=True)
    return similar


def build_report(entries: dict[str, str], similarity_threshold: float = 0.75) -> ReuseReport:
    return ReuseReport(
        duplicates=detect_duplicates(entries),
        similar_pairs=detect_similar(entries, threshold=similarity_threshold),
    )


def labels_in_duplicates(report: ReuseReport) -> set[str]:
    """Convenience: set of all labels that appear in any duplicate group."""
    result: set[str] = set()
    for group in report.duplicates:
        result.update(group.labels)
    return result
