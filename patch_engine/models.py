"""Data models for Smali patch engine."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any
import json
from pathlib import Path


class PatchStrategy(str, Enum):
    """Supported bytecode transformation strategies."""
    STUB_RETURN_VOID = "stub_return_void"
    STUB_RETURN_BOOL_TRUE = "stub_return_bool_true"
    STUB_RETURN_BOOL_FALSE = "stub_return_bool_false"
    STUB_RETURN_NULL = "stub_return_null"
    NEUTRALIZE_EXIT_CALLS = "neutralize_exit_calls"
    COMMENT_INVOCATION = "comment_invocation"


class Severity(str, Enum):
    """Severity or impact level of detected pattern."""
    CRITICAL = "critical"  # Anti-tamper, forced exit
    HIGH = "high"          # Interstitial / tracking ad SDK
    MEDIUM = "medium"      # Telemetry / background beacon
    LOW = "low"            # Informational / minor tracking

    @property
    def rank(self) -> int:
        """Numeric rank for severity threshold comparisons."""
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    def meets_minimum(self, minimum: "Severity") -> bool:
        """Returns True if this severity is at least as severe as minimum."""
        return self.rank >= minimum.rank


@dataclass
class PatchRule:
    """Represents a declarative rule for identifying and patching Smali code."""
    rule_id: str
    name: str
    description: str
    category: str
    severity: Severity
    target_class_pattern: str
    target_method: Optional[str] = None
    target_signature: Optional[str] = None
    target_return_type: Optional[str] = None
    strategy: PatchStrategy = PatchStrategy.STUB_RETURN_VOID
    replacement_instructions: Optional[List[str]] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PatchRule":
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            category=data.get("category", "adware"),
            severity=Severity(data.get("severity", "high")),
            target_class_pattern=data["target_class_pattern"],
            target_method=data.get("target_method"),
            target_signature=data.get("target_signature"),
            target_return_type=data.get("target_return_type"),
            strategy=PatchStrategy(data.get("strategy", "stub_return_void")),
            replacement_instructions=data.get("replacement_instructions"),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serializes rule metadata to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "severity": self.severity.value,
            "target_class_pattern": self.target_class_pattern,
            "target_method": self.target_method,
            "target_signature": self.target_signature,
            "target_return_type": self.target_return_type,
            "strategy": self.strategy.value,
        }

    def is_compatible_with_return_type(self, return_type: str) -> bool:
        """Checks whether this rule's strategy is valid for a Smali method return type."""
        if self.replacement_instructions:
            return True
        if self.strategy == PatchStrategy.STUB_RETURN_VOID:
            return return_type == "V"
        if self.strategy in (
            PatchStrategy.STUB_RETURN_BOOL_TRUE,
            PatchStrategy.STUB_RETURN_BOOL_FALSE,
        ):
            return return_type == "Z"
        if self.strategy == PatchStrategy.STUB_RETURN_NULL:
            return return_type.startswith("L") or return_type.startswith("[")
        return True


@dataclass
class ScanFinding:
    """Represents a matched pattern or unpatched routine discovered during scanning."""
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    file_path: Path
    line_number: int
    matched_text: str
    is_patched: bool = False


@dataclass
class PatchResult:
    """Result of applying a patch to a specific file."""
    file_path: Path
    rule_id: str
    success: bool
    changes_made: int
    message: str
    diff: Optional[str] = None


@dataclass
class PatchReport:
    """Comprehensive summary report of a scan or patch operation."""
    target_directory: Path
    total_files_scanned: int = 0
    findings: List[ScanFinding] = field(default_factory=list)
    results: List[PatchResult] = field(default_factory=list)
    dry_run: bool = False

    @property
    def total_changes(self) -> int:
        return sum(r.changes_made for r in self.results if r.success)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def unpatched_findings(self) -> int:
        return sum(1 for f in self.findings if not f.is_patched)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_directory": str(self.target_directory),
            "dry_run": self.dry_run,
            "total_files_scanned": self.total_files_scanned,
            "total_findings": self.total_findings,
            "unpatched_findings": self.unpatched_findings,
            "total_changes": self.total_changes,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity.value,
                    "file_path": str(f.file_path),
                    "line_number": f.line_number,
                    "matched_text": f.matched_text,
                    "is_patched": f.is_patched,
                }
                for f in self.findings
            ],
            "results": [
                {
                    "file_path": str(r.file_path),
                    "rule_id": r.rule_id,
                    "success": r.success,
                    "changes_made": r.changes_made,
                    "message": r.message,
                    **({"diff": r.diff} if r.diff is not None else {}),
                }
                for r in self.results
            ],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Smali Patch Audit Report",
            f"- **Target Directory:** `{self.target_directory}`",
            f"- **Mode:** `{'Dry Run' if self.dry_run else 'Live Execution'}`",
            f"- **Files Scanned:** {self.total_files_scanned}",
            f"- **Findings Detected:** {self.total_findings} ({self.unpatched_findings} unpatched)",
            f"- **Modifications Applied:** {self.total_changes}",
            "",
            "## Summary of Findings",
        ]
        if not self.findings:
            lines.append("No active or unpatched signatures detected.")
        else:
            lines.append("| Severity | Rule ID | Category | File | Line | Status |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for f in self.findings:
                status = "Patched" if f.is_patched else "**Unpatched**"
                rel_path = f.file_path.name
                lines.append(f"| {f.severity.value.upper()} | `{f.rule_id}` | {f.category} | `{rel_path}` | {f.line_number} | {status} |")

        if self.results:
            lines.append("")
            lines.append("## Patch Execution Results")
            lines.append("| Rule ID | File | Success | Modifications | Details |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for r in self.results:
                status_icon = "PASS" if r.success else "FAIL"
                lines.append(f"| `{r.rule_id}` | `{r.file_path.name}` | {status_icon} | {r.changes_made} | {r.message} |")

        return "\n".join(lines)


@dataclass
class RestoreResult:
    """Result of restoring a single Smali file from its backup."""
    backup_path: Path
    target_path: Path
    success: bool
    message: str


@dataclass
class RestoreReport:
    """Summary report for a backup restoration operation."""
    target_directory: Path
    backups_found: int = 0
    restored_count: int = 0
    dry_run: bool = False
    keep_backups: bool = False
    results: List[RestoreResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes the restore report to a JSON-compatible dictionary."""
        return {
            "target_directory": str(self.target_directory),
            "dry_run": self.dry_run,
            "keep_backups": self.keep_backups,
            "backups_found": self.backups_found,
            "restored_count": self.restored_count,
            "results": [
                {
                    "backup_path": str(r.backup_path),
                    "target_path": str(r.target_path),
                    "success": r.success,
                    "message": r.message,
                }
                for r in self.results
            ],
        }

    def to_markdown(self) -> str:
        """Formats the restore report as Markdown."""
        lines = [
            "# Smali Backup Restore Report",
            f"- **Target Directory:** `{self.target_directory}`",
            f"- **Mode:** `{'Dry Run' if self.dry_run else 'Live Execution'}`",
            f"- **Backups Found:** {self.backups_found}",
            f"- **Files Restored:** {self.restored_count}",
            "",
        ]
        if not self.results:
            lines.append("No `.smali.bak` backup files found.")
        else:
            lines.append("| Backup File | Target File | Status | Details |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for r in self.results:
                status = "PASS" if r.success else "FAIL"
                lines.append(
                    f"| `{r.backup_path.name}` | `{r.target_path.name}` | {status} | {r.message} |"
                )
        return "\n".join(lines)
