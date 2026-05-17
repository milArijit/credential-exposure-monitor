"""Unit tests for the monitor package (no network)."""

from __future__ import annotations

import csv
import tempfile
from pathlib import Path

import pytest

from monitor.csv_loader import load_credentials
from monitor.reuse_detector import build_report, detect_duplicates, detect_similar
from monitor.scorer import score_password
from monitor.strength_analyzer import analyze_strength


# ---------------------------------------------------------------------------
# strength_analyzer
# ---------------------------------------------------------------------------

def test_strength_flags_common_password():
    report = analyze_strength("password")
    assert report.is_common is True
    assert report.rating == "Very Weak"


def test_strength_counts_character_classes():
    report = analyze_strength("Abc123!@")
    assert report.has_lower
    assert report.has_upper
    assert report.has_digit
    assert report.has_symbol
    assert report.composition_score == 4


def test_strength_entropy_grows_with_length():
    short = analyze_strength("Ab1!")
    long_ = analyze_strength("Ab1!Ab1!Ab1!Ab1!")
    assert long_.entropy_bits > short.entropy_bits


# ---------------------------------------------------------------------------
# reuse_detector
# ---------------------------------------------------------------------------

def test_detect_duplicates_finds_shared_passwords():
    entries = {
        "github": "samepass",
        "gitlab": "samepass",
        "bank": "uniquepass",
    }
    duplicates = detect_duplicates(entries)
    assert len(duplicates) == 1
    assert set(duplicates[0].labels) == {"github", "gitlab"}


def test_detect_similar_finds_near_duplicates():
    entries = {
        "site_a": "MyP@ssw0rd1",
        "site_b": "MyP@ssw0rd2",
        "site_c": "totallydifferent",
    }
    pairs = detect_similar(entries, threshold=0.7)
    assert len(pairs) == 1
    assert {pairs[0].label_a, pairs[0].label_b} == {"site_a", "site_b"}


def test_build_report_combines_both():
    entries = {
        "a": "samepass",
        "b": "samepass",
        "c": "samepasx",  # near-duplicate of a/b
        "d": "elsewhere",
    }
    report = build_report(entries, similarity_threshold=0.7)
    assert len(report.duplicates) == 1
    assert any(p.similarity >= 0.7 for p in report.similar_pairs)


# ---------------------------------------------------------------------------
# scorer
# ---------------------------------------------------------------------------

def test_scorer_penalises_breach():
    strength = analyze_strength("Tr0ub4dor&3")
    clean = score_password(strength, breach_count=0)
    breached = score_password(strength, breach_count=1000)
    assert breached.score < clean.score


def test_scorer_grade_floor():
    strength = analyze_strength("password")
    score = score_password(strength, breach_count=1_000_000, is_reused=True)
    assert score.score == 0
    assert score.grade == "F"


def test_scorer_strong_password_gets_a():
    strength = analyze_strength("9!sP#vL@2qE&4nK%wXz")
    score = score_password(strength, breach_count=0)
    assert score.grade in {"A", "B"}


# ---------------------------------------------------------------------------
# csv_loader
# ---------------------------------------------------------------------------

def test_csv_loader_handles_common_columns():
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".csv", delete=False, encoding="utf-8", newline=""
    ) as tmp:
        writer = csv.writer(tmp)
        writer.writerow(["name", "url", "username", "password"])
        writer.writerow(["GitHub", "github.com", "alice", "secret1"])
        writer.writerow(["", "gitlab.com", "alice", "secret2"])
        writer.writerow(["Empty", "x.com", "alice", ""])  # should be skipped
        tmp_path = Path(tmp.name)

    try:
        entries = load_credentials(tmp_path)
    finally:
        tmp_path.unlink()

    assert len(entries) == 2
    assert entries[0].label == "GitHub"
    assert entries[1].label == "gitlab.com"  # fell back to URL


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
