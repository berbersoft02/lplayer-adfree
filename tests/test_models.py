"""Unit tests for patch engine models."""

import sys
from pathlib import Path

# Ensure repository root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest

from patch_engine.models import (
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


class TestPatchModels(unittest.TestCase):
    """Tests for PatchRule, ScanFinding, PatchResult, and PatchReport."""

    def test_patch_rule_from_dict(self):
        data = {
            "rule_id": "TEST-001",
            "name": "Test Rule",
            "description": "Test description",
            "category": "test-cat",
            "severity": "critical",
            "target_class_pattern": ".*Test.*",
            "target_method": "doTest",
            "strategy": "stub_return_void",
        }
        rule = PatchRule.from_dict(data)
        self.assertEqual(rule.rule_id, "TEST-001")
        self.assertEqual(rule.severity, Severity.CRITICAL)
        self.assertEqual(rule.strategy, PatchStrategy.STUB_RETURN_VOID)

    def test_patch_report_metrics_and_serialization(self):
        report = PatchReport(
            target_directory=Path("/fake/target"),
            total_files_scanned=5,
            findings=[
                ScanFinding(
                    rule_id="RULE-1",
                    rule_name="Rule 1",
                    category="anti-tamper",
                    severity=Severity.CRITICAL,
                    file_path=Path("A.smali"),
                    line_number=10,
                    matched_text="exit",
                    is_patched=False,
                ),
                ScanFinding(
                    rule_id="RULE-2",
                    rule_name="Rule 2",
                    category="adware",
                    severity=Severity.HIGH,
                    file_path=Path("B.smali"),
                    line_number=20,
                    matched_text="init",
                    is_patched=True,
                ),
            ],
            results=[
                PatchResult(
                    file_path=Path("A.smali"),
                    rule_id="RULE-1",
                    success=True,
                    changes_made=2,
                    message="Neutralized",
                ),
                PatchResult(
                    file_path=Path("C.smali"),
                    rule_id="RULE-3",
                    success=False,
                    changes_made=0,
                    message="Failed",
                ),
            ],
            dry_run=False,
        )

        self.assertEqual(report.total_findings, 2)
        self.assertEqual(report.unpatched_findings, 1)
        self.assertEqual(report.total_changes, 2)

        data = report.to_dict()
        self.assertEqual(data["total_files_scanned"], 5)
        self.assertEqual(data["total_changes"], 2)
        self.assertEqual(len(data["findings"]), 2)
        self.assertEqual(len(data["results"]), 2)

        markdown = report.to_markdown()
        self.assertIn("# Smali Patch Audit Report", markdown)
        self.assertIn("CRITICAL", markdown)
        self.assertIn("RULE-1", markdown)
        self.assertIn("A.smali", markdown)

    def test_severity_ranking_and_return_type_compatibility(self):
        self.assertTrue(Severity.CRITICAL.meets_minimum(Severity.HIGH))
        self.assertTrue(Severity.HIGH.meets_minimum(Severity.HIGH))
        self.assertFalse(Severity.MEDIUM.meets_minimum(Severity.HIGH))

        void_rule = PatchRule(
            rule_id="R-VOID",
            name="Void",
            description="",
            category="adware",
            severity=Severity.HIGH,
            target_class_pattern=".*",
            target_method="init",
            strategy=PatchStrategy.STUB_RETURN_VOID,
        )
        self.assertTrue(void_rule.is_compatible_with_return_type("V"))
        self.assertFalse(void_rule.is_compatible_with_return_type("Z"))

        bool_rule = PatchRule(
            rule_id="R-BOOL",
            name="Bool",
            description="",
            category="anti-tamper",
            severity=Severity.CRITICAL,
            target_class_pattern=".*",
            target_method="verify",
            strategy=PatchStrategy.STUB_RETURN_BOOL_TRUE,
        )
        self.assertTrue(bool_rule.is_compatible_with_return_type("Z"))
        self.assertFalse(bool_rule.is_compatible_with_return_type("V"))

        null_rule = PatchRule(
            rule_id="R-NULL",
            name="Null",
            description="",
            category="adware",
            severity=Severity.MEDIUM,
            target_class_pattern=".*",
            target_method="getAd",
            target_return_type="Ljava/lang/Object;",
            strategy=PatchStrategy.STUB_RETURN_NULL,
        )
        self.assertTrue(null_rule.is_compatible_with_return_type("Ljava/lang/Object;"))
        self.assertTrue(null_rule.is_compatible_with_return_type("[B"))
        self.assertFalse(null_rule.is_compatible_with_return_type("V"))
        self.assertEqual(null_rule.to_dict()["target_return_type"], "Ljava/lang/Object;")

    def test_restore_report_serialization(self):
        report = RestoreReport(
            target_directory=Path("/fake/target"),
            backups_found=1,
            restored_count=1,
            dry_run=False,
            keep_backups=False,
            results=[
                RestoreResult(
                    backup_path=Path("/fake/target/Foo.smali.bak"),
                    target_path=Path("/fake/target/Foo.smali"),
                    success=True,
                    message="Restored from backup",
                )
            ],
        )
        data = report.to_dict()
        self.assertEqual(data["backups_found"], 1)
        self.assertEqual(data["restored_count"], 1)
        self.assertEqual(len(data["results"]), 1)
        md = report.to_markdown()
        self.assertIn("# Smali Backup Restore Report", md)
        self.assertIn("Foo.smali.bak", md)

    def test_rule_validation_and_duplicate_id_errors(self):
        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({"rule_id": "BAD-1", "name": "Missing class"})

        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "BAD-REGEX",
                "name": "Invalid Regex",
                "target_class_pattern": "[unclosed",
                "target_method": "init",
            })

        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "BAD-TARGET",
                "name": "No target",
                "target_class_pattern": ".*",
            })

        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "BAD-COMPAT",
                "name": "Incompatible return type",
                "target_class_pattern": ".*",
                "target_method": "check",
                "target_return_type": "V",
                "strategy": "stub_return_bool_true",
            })

        r1 = PatchRule(
            rule_id="DUP-1",
            name="One",
            description="",
            category="adware",
            severity=Severity.HIGH,
            target_class_pattern=".*",
            target_method="a",
        )
        r2 = PatchRule(
            rule_id="dup-1",
            name="Two",
            description="",
            category="adware",
            severity=Severity.HIGH,
            target_class_pattern=".*",
            target_method="b",
        )
        with self.assertRaises(RuleValidationError):
            validate_rules([r1, r2])

    def test_verification_report_serialization(self):
        report = VerificationReport(
            target_directory=Path("/fake/target"),
            total_files_scanned=3,
            findings=[
                ScanFinding(
                    rule_id="PAIRIP-001",
                    rule_name="PairIP",
                    category="anti-tamper",
                    severity=Severity.CRITICAL,
                    file_path=Path("A.smali"),
                    line_number=5,
                    matched_text="Method: verifySignature",
                    is_patched=False,
                )
            ],
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.unpatched_findings, 1)
        data = report.to_dict()
        self.assertFalse(data["passed"])
        self.assertEqual(data["unpatched_findings"], 1)

        markdown = report.to_markdown()
        self.assertIn("# Smali Verification Report", markdown)
        self.assertIn("`FAIL`", markdown)
        self.assertIn("PAIRIP-001", markdown)

    def test_target_params_validation_and_serialization(self):
        rule = PatchRule.from_dict({
            "rule_id": "PARAM-001",
            "name": "Context-only init",
            "target_class_pattern": ".*Init.*",
            "target_method": "init",
            "target_params": r"Landroid/content/Context;",
            "strategy": "stub_return_void",
        })
        self.assertEqual(rule.target_params, r"Landroid/content/Context;")
        self.assertEqual(rule.to_dict()["target_params"], r"Landroid/content/Context;")

        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "PARAM-BAD-REGEX",
                "name": "Bad param regex",
                "target_class_pattern": ".*",
                "target_method": "init",
                "target_params": "[unclosed",
            })

        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "PARAM-NO-METHOD",
                "name": "Param without method",
                "target_class_pattern": ".*",
                "target_signature": "exit",
                "target_params": "I",
            })

    def test_exclude_class_pattern_int_stubs_and_strategy_target_validation(self):
        rule = PatchRule.from_dict({
            "rule_id": "INT-ZERO-001",
            "name": "Force ad status zero",
            "target_class_pattern": ".*Ad.*",
            "exclude_class_pattern": r"^Landroidx/.*",
            "target_method": "getAdState",
            "target_return_type": "I",
            "strategy": "stub_return_int_zero",
            "replacement_instructions": ["    .locals 1", "    const/4 v0, 0x0", "    return v0"],
        })
        serialized = rule.to_dict()
        self.assertEqual(serialized["exclude_class_pattern"], r"^Landroidx/.*")
        self.assertEqual(len(serialized["replacement_instructions"]), 3)

        int_one = PatchRule(
            rule_id="INT-ONE-001",
            name="Force license code one",
            description="",
            category="anti-tamper",
            severity=Severity.HIGH,
            target_class_pattern=".*",
            target_method="getLicenseCode",
            strategy=PatchStrategy.STUB_RETURN_INT_ONE,
        )
        for t in ("I", "S", "B"):
            self.assertTrue(int_one.is_compatible_with_return_type(t))
        for t in ("V", "Z", "Ljava/lang/String;"):
            self.assertFalse(int_one.is_compatible_with_return_type(t))

        # Invalid exclude_class_pattern (empty, non-string, bad regex)
        for bad_exclude in ("", 123, "[unclosed"):
            with self.assertRaises(RuleValidationError):
                PatchRule.from_dict({
                    "rule_id": "BAD-EXCL",
                    "name": "Bad exclude",
                    "target_class_pattern": ".*",
                    "exclude_class_pattern": bad_exclude,
                    "target_method": "init",
                })

        # Strategy/target mismatch: line rule using method stub strategy
        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "BAD-LINE-STRAT",
                "name": "Method strategy on line rule",
                "target_class_pattern": ".*",
                "target_signature": r"Ljava/lang/System;->exit\(I\)V",
                "strategy": "stub_return_void",
            })

        # Strategy/target mismatch: method rule using line strategy without replacement_instructions
        with self.assertRaises(RuleValidationError):
            PatchRule.from_dict({
                "rule_id": "BAD-METH-STRAT",
                "name": "Line strategy on method rule",
                "target_class_pattern": ".*",
                "target_method": "init",
                "strategy": "comment_invocation",
            })


if __name__ == "__main__":
    unittest.main()
