"""Automated Smali Patch Engine for LPlayer Ad-Free Mod."""

from .models import (
    PatchRule,
    PatchStrategy,
    Severity,
    ScanFinding,
    PatchResult,
    PatchReport,
    RestoreResult,
    RestoreReport,
    VerificationReport,
    RuleValidationError,
    validate_rules,
)
from .scanner import SmaliScanner
from .transformer import SmaliTransformer
from .engine import PatchEngine

__version__ = "1.1.0"

__all__ = [
    "PatchRule",
    "PatchStrategy",
    "Severity",
    "ScanFinding",
    "PatchResult",
    "PatchReport",
    "RestoreResult",
    "RestoreReport",
    "VerificationReport",
    "RuleValidationError",
    "validate_rules",
    "SmaliScanner",
    "SmaliTransformer",
    "PatchEngine",
]
