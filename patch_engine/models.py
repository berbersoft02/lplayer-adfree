"""Data models for Smali patch engine."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any, Sequence
import json
import re
from pathlib import Path


class RuleValidationError(ValueError):
    """Raised when a patch rule or ruleset fails schema or regex validation."""


class PatchStrategy(str, Enum):
    """Supported bytecode transformation strategies."""
    STUB_RETURN_VOID = "stub_return_void"
    STUB_RETURN_BOOL_TRUE = "stub_return_bool_true"
    STUB_RETURN_BOOL_FALSE = "stub_return_bool_false"
    STUB_RETURN_INT_ZERO = "stub_return_int_zero"
    STUB_RETURN_INT_ONE = "stub_return_int_one"
    STUB_RETURN_NULL = "stub_return_null"
    NEUTRALIZE_EXIT_CALLS = "neutralize_exit_calls"
    COMMENT_INVOCATION = "comment_invocation"


_LINE_STRATEGIES = frozenset({
    PatchStrategy.NEUTRALIZE_EXIT_CALLS,
    PatchStrategy.COMMENT_INVOCATION,
})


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
    target_params: Optional[str] = None
    target_signature: Optional[str] = None
    target_return_type: Optional[str] = None
    strategy: PatchStrategy = PatchStrategy.STUB_RETURN_VOID
    replacement_instructions: Optional[List[str]] = None
    exclude_class_pattern: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PatchRule":
        if not isinstance(data, dict):
            raise RuleValidationError("Each rule entry must be a JSON object.")

        missing = [
            key for key in ("rule_id", "name", "target_class_pattern") if key not in data
        ]
        if missing:
            raise RuleValidationError(
                f"Rule entry is missing required field(s): {', '.join(missing)}"
            )

        try:
            severity = Severity(data.get("severity", "high"))
        except ValueError as exc:
            raise RuleValidationError(
                f"Rule '{data.get('rule_id', '?')}' has invalid severity: {data.get('severity')}"
            ) from exc

        try:
            strategy = PatchStrategy(data.get("strategy", "stub_return_void"))
        except ValueError as exc:
            raise RuleValidationError(
                f"Rule '{data.get('rule_id', '?')}' has invalid strategy: {data.get('strategy')}"
            ) from exc

        replacement_instructions = data.get("replacement_instructions")
        if replacement_instructions is not None and (
            not isinstance(replacement_instructions, list)
            or not all(isinstance(line, str) for line in replacement_instructions)
        ):
            raise RuleValidationError(
                f"Rule '{data.get('rule_id', '?')}' replacement_instructions must be a list of strings."
            )

        target_params = data.get("target_params")
        if target_params is not None and not isinstance(target_params, str):
            raise RuleValidationError(
                f"Rule '{data.get('rule_id', '?')}' target_params must be a string."
            )

        exclude_class_pattern = data.get("exclude_class_pattern")
        if exclude_class_pattern is not None and not isinstance(exclude_class_pattern, str):
            raise RuleValidationError(
                f"Rule '{data.get('rule_id', '?')}' exclude_class_pattern must be a string."
            )

        rule = cls(
            rule_id=str(data["rule_id"]),
            name=str(data["name"]),
            description=str(data.get("description", "")),
            category=str(data.get("category", "adware")),
            severity=severity,
            target_class_pattern=str(data["target_class_pattern"]),
            target_method=data.get("target_method"),
            target_params=target_params,
            target_signature=data.get("target_signature"),
            target_return_type=data.get("target_return_type"),
            strategy=strategy,
            replacement_instructions=replacement_instructions,
            exclude_class_pattern=exclude_class_pattern,
        )
        rule.validate()
        return rule

    def validate(self) -> None:
        """Validates rule fields, regex patterns, and strategy compatibility."""
        if not self.rule_id or not self.rule_id.strip():
            raise RuleValidationError("Rule 'rule_id' must be a non-empty string.")
        if not self.name or not self.name.strip():
            raise RuleValidationError(f"Rule '{self.rule_id}' must have a non-empty 'name'.")
        if not self.category or not self.category.strip():
            raise RuleValidationError(
                f"Rule '{self.rule_id}' must have a non-empty 'category'."
            )
        if not self.target_class_pattern or not self.target_class_pattern.strip():
            raise RuleValidationError(
                f"Rule '{self.rule_id}' must define 'target_class_pattern'."
            )
        if not self.target_method and not self.target_signature:
            raise RuleValidationError(
                f"Rule '{self.rule_id}' must specify either 'target_method' or 'target_signature'."
            )

        try:
            re.compile(self.target_class_pattern)
        except re.error as exc:
            raise RuleValidationError(
                f"Rule '{self.rule_id}' has invalid target_class_pattern regex: {exc}"
            ) from exc

        if self.exclude_class_pattern is not None:
            if not self.exclude_class_pattern.strip():
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' exclude_class_pattern must be non-empty when provided."
                )
            try:
                re.compile(self.exclude_class_pattern)
            except re.error as exc:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' has invalid exclude_class_pattern regex: {exc}"
                ) from exc

        if self.target_signature and not self.target_method:
            if self.strategy not in _LINE_STRATEGIES:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' strategy '{self.strategy.value}' is only valid "
                    "for method rules; use 'neutralize_exit_calls' or 'comment_invocation' "
                    "with 'target_signature'."
                )
        elif self.target_method and not self.target_signature and not self.replacement_instructions:
            if self.strategy in _LINE_STRATEGIES:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' strategy '{self.strategy.value}' requires "
                    "'target_signature' (or explicit 'replacement_instructions')."
                )

        if self.target_method:
            try:
                re.compile(f"^(?:{self.target_method})$")
            except re.error as exc:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' has invalid target_method regex: {exc}"
                ) from exc

        if self.target_params is not None:
            if not self.target_method:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' cannot define 'target_params' without 'target_method'."
                )
            try:
                re.compile(f"^(?:{self.target_params})$")
            except re.error as exc:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' has invalid target_params regex: {exc}"
                ) from exc

        if self.target_signature:
            try:
                re.compile(self.target_signature)
            except re.error as exc:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' has invalid target_signature regex: {exc}"
                ) from exc

        if self.target_return_type:
            try:
                re.compile(f"^(?:{self.target_return_type})$")
            except re.error as exc:
                raise RuleValidationError(
                    f"Rule '{self.rule_id}' has invalid target_return_type regex: {exc}"
                ) from exc

            # When target_return_type is a concrete Smali descriptor, verify strategy compatibility
            if re.fullmatch(r"\[*(?:[VZBSCIJFD]|L[a-zA-Z0-9_/$]+;)", self.target_return_type):
                if not self.is_compatible_with_return_type(self.target_return_type):
                    raise RuleValidationError(
                        f"Rule '{self.rule_id}' strategy '{self.strategy.value}' is incompatible "
                        f"with target_return_type '{self.target_return_type}'."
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
            "exclude_class_pattern": self.exclude_class_pattern,
            "target_method": self.target_method,
            "target_params": self.target_params,
            "target_signature": self.target_signature,
            "target_return_type": self.target_return_type,
            "strategy": self.strategy.value,
            **(
                {"replacement_instructions": self.replacement_instructions}
                if self.replacement_instructions is not None
                else {}
            ),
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
        if self.strategy in (
            PatchStrategy.STUB_RETURN_INT_ZERO,
            PatchStrategy.STUB_RETURN_INT_ONE,
        ):
            return return_type in ("I", "S", "B")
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
            lines.extend(_format_findings_table(self.findings))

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


@dataclass
class VerificationReport:
    """Summary report for a post-patch verification run."""
    target_directory: Path
    total_files_scanned: int = 0
    findings: List[ScanFinding] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def unpatched_findings_list(self) -> List[ScanFinding]:
        return [f for f in self.findings if not f.is_patched]

    @property
    def unpatched_findings(self) -> int:
        return len(self.unpatched_findings_list)

    @property
    def passed(self) -> bool:
        return self.unpatched_findings == 0

    def to_dict(self) -> Dict[str, Any]:
        """Serializes verification results to a JSON-compatible dictionary."""
        return {
            "target_directory": str(self.target_directory),
            "passed": self.passed,
            "total_files_scanned": self.total_files_scanned,
            "total_findings": self.total_findings,
            "unpatched_findings": self.unpatched_findings,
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
        }

    def to_markdown(self) -> str:
        """Formats the verification report as Markdown."""
        status_label = "PASS" if self.passed else "FAIL"
        lines = [
            "# Smali Verification Report",
            f"- **Target Directory:** `{self.target_directory}`",
            f"- **Status:** `{status_label}`",
            f"- **Files Scanned:** {self.total_files_scanned}",
            f"- **Findings Detected:** {self.total_findings} ({self.unpatched_findings} unpatched)",
            "",
            "## Verification Findings",
        ]
        if not self.findings:
            lines.append("No target signatures detected.")
        else:
            lines.extend(_format_findings_table(self.findings))
        return "\n".join(lines)


def _format_findings_table(findings: Sequence[ScanFinding]) -> List[str]:
    """Formats a sequence of ScanFinding objects as a Markdown table."""
    lines = [
        "| Severity | Rule ID | Category | File | Line | Status |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in findings:
        status = "Patched" if f.is_patched else "**Unpatched**"
        lines.append(
            f"| {f.severity.value.upper()} | `{f.rule_id}` | {f.category} | `{f.file_path.name}` | {f.line_number} | {status} |"
        )
    return lines


def validate_rules(rules: Sequence[PatchRule]) -> None:
    """Validates every rule in a sequence and enforces unique rule IDs."""
    seen_ids: set[str] = set()
    for rule in rules:
        rule.validate()
        normalized_id = rule.rule_id.strip().upper()
        if normalized_id in seen_ids:
            raise RuleValidationError(f"Duplicate rule_id detected: '{rule.rule_id}'.")
        seen_ids.add(normalized_id)
