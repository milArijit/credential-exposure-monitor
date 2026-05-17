"""Smart Password & Credential Exposure Monitor."""

from .breach_checker import check_password_breach, BreachCheckError
from .strength_analyzer import analyze_strength, StrengthReport
from .reuse_detector import build_report, ReuseReport, DuplicateGroup, SimilarPair
from .scorer import score_password, SecurityScore
from .csv_loader import load_credentials, CredentialEntry

__all__ = [
    "check_password_breach",
    "BreachCheckError",
    "analyze_strength",
    "StrengthReport",
    "build_report",
    "ReuseReport",
    "DuplicateGroup",
    "SimilarPair",
    "score_password",
    "SecurityScore",
    "load_credentials",
    "CredentialEntry",
]

__version__ = "0.1.0"
