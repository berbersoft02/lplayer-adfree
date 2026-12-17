"""Smali patch engine orchestrator."""

import json
import shutil
from pathlib import Path
from typing import List, Optional, Sequence

from .models import (
    PatchRule,
    PatchReport,
    PatchResult,
    RestoreReport,
    RestoreResult,
    RuleValidationError,
    Severity,
    VerificationReport,
    validate_rules,
)
from .scanner import SmaliScanner
from .transformer import SmaliTransformer


class PatchEngine:
    """Coordinates scanning, rule matching, bytecode transformations, and reporting."""

    def __init__(self, rules_file: Optional[Path] = None):
        if rules_file is not None:
            rules_path = Path(rules_file)
            if not rules_path.exists():
                raise FileNotFoundError(f"Rules file not found: {rules_path}")
            self.rules = self._load_rules(rules_path)
        else:
            default_path = Path(__file__).parent / "rules.json"
            self.rules = self._load_rules(default_path) if default_path.exists() else []
            validate_rules(self.rules)

        self.scanner = SmaliScanner(self.rules)
        self.transformer = SmaliTransformer(self.rules)

    @staticmethod
    def _load_rules(rules_path: Path) -> List[PatchRule]:
        try:
            with open(rules_path, "r", encoding="utf-8") as f:
                raw_rules = json.load(f)
        except json.JSONDecodeError as exc:
            raise RuleValidationError(
                f"Invalid JSON in rules file '{rules_path}': {exc}"
            ) from exc

        if not isinstance(raw_rules, list):
            raise RuleValidationError(
                f"Rules file '{rules_path}' must contain a JSON array of rule objects."
            )

        rules = [PatchRule.from_dict(r) for r in raw_rules]
        validate_rules(rules)
        return rules

    @staticmethod
    def _ensure_target_exists(target_dir: Path) -> Path:
        target_path = Path(target_dir)
        if not target_path.exists():
            raise FileNotFoundError(f"Target path not found: {target_path}")
        return target_path

    def filter_rules(
        self,
        categories: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        min_severity: Optional[Severity] = None,
        exclude_rule_ids: Optional[Sequence[str]] = None,
    ) -> List[PatchRule]:
        """Returns rules matching the optional category, rule ID, exclusion, and severity filters."""
        cat_set = {c.lower() for c in categories} if categories else None
        id_set = {r.upper() for r in rule_ids} if rule_ids else None
        exclude_set = {r.upper() for r in exclude_rule_ids} if exclude_rule_ids else None
        filtered: List[PatchRule] = []
        for rule in self.rules:
            if cat_set is not None and rule.category.lower() not in cat_set:
                continue
            if id_set is not None and rule.rule_id.upper() not in id_set:
                continue
            if exclude_set is not None and rule.rule_id.upper() in exclude_set:
                continue
            if min_severity is not None and not rule.severity.meets_minimum(min_severity):
                continue
            filtered.append(rule)
        return filtered

    def _get_components(
        self,
        categories: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        min_severity: Optional[Severity] = None,
        exclude_rule_ids: Optional[Sequence[str]] = None,
    ) -> tuple[SmaliScanner, SmaliTransformer]:
        if (
            categories is None
            and rule_ids is None
            and min_severity is None
            and exclude_rule_ids is None
        ):
            return self.scanner, self.transformer
        active_rules = self.filter_rules(
            categories=categories,
            rule_ids=rule_ids,
            min_severity=min_severity,
            exclude_rule_ids=exclude_rule_ids,
        )
        return SmaliScanner(active_rules), SmaliTransformer(active_rules)

    def scan(
        self,
        target_dir: Path,
        categories: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        min_severity: Optional[Severity] = None,
        exclude_rule_ids: Optional[Sequence[str]] = None,
    ) -> PatchReport:
        """Performs a read-only scan of smali files in target_dir."""
        target_path = self._ensure_target_exists(target_dir)
        scanner, _ = self._get_components(
            categories, rule_ids, min_severity, exclude_rule_ids
        )
        total_files, findings = scanner.scan_directory(target_path)
        return PatchReport(
            target_directory=target_path,
            total_files_scanned=total_files,
            findings=findings,
            results=[],
            dry_run=True,
        )

    def patch(
        self,
        target_dir: Path,
        dry_run: bool = False,
        backup: bool = True,
        categories: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        min_severity: Optional[Severity] = None,
        exclude_rule_ids: Optional[Sequence[str]] = None,
    ) -> PatchReport:
        """Applies patch rules to all smali files in target_dir."""
        target_path = self._ensure_target_exists(target_dir)
        scanner, transformer = self._get_components(
            categories, rule_ids, min_severity, exclude_rule_ids
        )
        files = scanner.find_smali_files(target_path)
        all_results: List[PatchResult] = []

        for f in files:
            try:
                with open(f, "r", encoding="utf-8", errors="replace") as fh:
                    orig_content = fh.read()
            except Exception as e:
                all_results.append(
                    PatchResult(
                        file_path=f,
                        rule_id="IO_ERROR",
                        success=False,
                        changes_made=0,
                        message=f"Could not read file: {e}",
                    )
                )
                continue

            new_content, results = transformer.transform_content(orig_content, f)
            all_results.extend(results)

            if results and not dry_run:
                if backup:
                    bak_file = f.with_suffix(f.suffix + ".bak")
                    if not bak_file.exists():
                        shutil.copy2(f, bak_file)

                with open(f, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(new_content)

        # After patching or during dry run, re-scan to show post-patch status
        _, post_findings = scanner.scan_directory(target_path)

        return PatchReport(
            target_directory=target_path,
            total_files_scanned=len(files),
            findings=post_findings,
            results=all_results,
            dry_run=dry_run,
        )

    def verify_report(
        self,
        target_dir: Path,
        categories: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        min_severity: Optional[Severity] = None,
        exclude_rule_ids: Optional[Sequence[str]] = None,
    ) -> VerificationReport:
        """Runs post-patch verification and returns a detailed VerificationReport."""
        target_path = self._ensure_target_exists(target_dir)
        scanner, _ = self._get_components(
            categories, rule_ids, min_severity, exclude_rule_ids
        )
        total_files, findings = scanner.scan_directory(target_path)
        return VerificationReport(
            target_directory=target_path,
            total_files_scanned=total_files,
            findings=findings,
        )

    def verify(
        self,
        target_dir: Path,
        categories: Optional[Sequence[str]] = None,
        rule_ids: Optional[Sequence[str]] = None,
        min_severity: Optional[Severity] = None,
        exclude_rule_ids: Optional[Sequence[str]] = None,
    ) -> bool:
        """Verifies that all target files in target_dir have zero unpatched findings."""
        return self.verify_report(
            target_dir=target_dir,
            categories=categories,
            rule_ids=rule_ids,
            min_severity=min_severity,
            exclude_rule_ids=exclude_rule_ids,
        ).passed

    def restore(
        self,
        target_dir: Path,
        keep_backups: bool = False,
        dry_run: bool = False,
    ) -> RestoreReport:
        """Restores Smali files from `.smali.bak` backup files created during patching."""
        target_path = Path(target_dir)
        if not target_path.exists():
            return RestoreReport(
                target_directory=target_path,
                dry_run=dry_run,
                keep_backups=keep_backups,
            )

        if target_path.is_file():
            if target_path.name.endswith(".smali.bak"):
                bak_files = [target_path]
            elif target_path.suffix == ".smali":
                candidate = target_path.with_suffix(".smali.bak")
                bak_files = [candidate] if candidate.exists() else []
            else:
                bak_files = []
        else:
            bak_files = sorted(target_path.rglob("*.smali.bak"))

        results: List[RestoreResult] = []
        restored_count = 0

        for bak_file in bak_files:
            restored_target = bak_file.with_suffix("")
            if dry_run:
                restored_count += 1
                results.append(
                    RestoreResult(
                        backup_path=bak_file,
                        target_path=restored_target,
                        success=True,
                        message="Would restore from backup (dry-run)",
                    )
                )
                continue

            try:
                shutil.copy2(bak_file, restored_target)
                if not keep_backups:
                    bak_file.unlink()
                restored_count += 1
                msg = "Restored from backup" + (" (backup kept)" if keep_backups else "")
                results.append(
                    RestoreResult(
                        backup_path=bak_file,
                        target_path=restored_target,
                        success=True,
                        message=msg,
                    )
                )
            except Exception as e:
                results.append(
                    RestoreResult(
                        backup_path=bak_file,
                        target_path=restored_target,
                        success=False,
                        message=f"Failed to restore: {e}",
                    )
                )

        return RestoreReport(
            target_directory=target_path,
            backups_found=len(bak_files),
            restored_count=restored_count,
            dry_run=dry_run,
            keep_backups=keep_backups,
            results=results,
        )
