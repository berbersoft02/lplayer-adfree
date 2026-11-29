"""Unit tests for SmaliScanner."""

import sys
from pathlib import Path

# Ensure repository root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest

import tempfile
import shutil
from patch_engine.scanner import SmaliScanner
from patch_engine.models import PatchRule, PatchStrategy, Severity


class TestSmaliScanner(unittest.TestCase):
    """Tests for scanner pattern recognition and classification."""

    def setUp(self):
        self.fixtures_dir = Path(__file__).parent / "fixtures"
        self.scanner = SmaliScanner()

    def test_find_smali_files(self):
        files = self.scanner.find_smali_files(self.fixtures_dir)
        self.assertGreaterEqual(len(files), 4)
        for f in files:
            self.assertEqual(f.suffix, ".smali")

    def test_scan_pairip_verification(self):
        pairip_file = self.fixtures_dir / "PairIPVerification.smali"
        findings = self.scanner.scan_file(pairip_file)

        rule_ids = [f.rule_id for f in findings]
        self.assertIn("PAIRIP-001", rule_ids)
        self.assertIn("PAIRIP-002", rule_ids)

        exit_finding = next(f for f in findings if f.rule_id == "PAIRIP-002")
        self.assertIn("System;->exit", exit_finding.matched_text)
        self.assertEqual(exit_finding.severity, Severity.CRITICAL)
        self.assertFalse(exit_finding.is_patched)

    def test_scan_mobile_ads_initializer(self):
        gma_file = self.fixtures_dir / "MobileAdsInitializer.smali"
        findings = self.scanner.scan_file(gma_file)

        rule_ids = [f.rule_id for f in findings]
        self.assertIn("GMA-001", rule_ids)

    def test_scan_pangle_initializer(self):
        pangle_file = self.fixtures_dir / "PangleInitializer.smali"
        findings = self.scanner.scan_file(pangle_file)

        rule_ids = [f.rule_id for f in findings]
        self.assertIn("PANGLE-001", rule_ids)

    def test_scan_process_terminator(self):
        term_file = self.fixtures_dir / "ProcessTerminator.smali"
        findings = self.scanner.scan_file(term_file)

        rule_ids = [f.rule_id for f in findings]
        self.assertIn("PAIRIP-002", rule_ids)

    def test_return_type_compatibility_and_case_insensitive_line_rules(self):
        temp_dir = Path(tempfile.mkdtemp(prefix="test_scanner_edge_"))
        try:
            smali_file = temp_dir / "MixedCaseAdHelper.smali"
            smali_file.write_text(
                "\n".join([
                    ".class public Lcom/example/MixedCaseAdHelper;",
                    ".super Ljava/lang/Object;",
                    ".method public static initialize(Landroid/content/Context;)Z",
                    "    .locals 1",
                    "    const/4 v0, 0x0",
                    "    return v0",
                    ".end method",
                    ".method public static fetchBanner()Ljava/lang/Object;",
                    "    .locals 1",
                    "    # [PATCHED: Object return stubbed to null]",
                    "    const/4 v0, 0x0",
                    "    return-object v0",
                    ".end method",
                    ".method public static kill()V",
                    "    .locals 0",
                    "    invoke-static {v0}, Ljava/lang/System;->exit(I)V",
                    "    return-void",
                    ".end method",
                ]),
                encoding="utf-8",
            )
            rules = [
                PatchRule(
                    rule_id="VOID-ONLY",
                    name="Void Init",
                    description="",
                    category="adware",
                    severity=Severity.HIGH,
                    target_class_pattern=".*adhelper.*",
                    target_method="initialize",
                    strategy=PatchStrategy.STUB_RETURN_VOID,
                ),
                PatchRule(
                    rule_id="NULL-STUB",
                    name="Null Banner",
                    description="",
                    category="adware",
                    severity=Severity.MEDIUM,
                    target_class_pattern=".*adhelper.*",
                    target_method="fetchBanner",
                    strategy=PatchStrategy.STUB_RETURN_NULL,
                ),
                PatchRule(
                    rule_id="LINE-CASE",
                    name="Case-insensitive line rule",
                    description="",
                    category="anti-tamper",
                    severity=Severity.CRITICAL,
                    target_class_pattern="mixedcaseadhelper",
                    target_signature=r"Ljava/lang/System;->exit\(I\)V",
                    strategy=PatchStrategy.NEUTRALIZE_EXIT_CALLS,
                ),
            ]
            scanner = SmaliScanner(rules)
            findings = scanner.scan_file(smali_file)
            by_id = {f.rule_id: f for f in findings}
            self.assertNotIn("VOID-ONLY", by_id)
            self.assertIn("NULL-STUB", by_id)
            self.assertTrue(by_id["NULL-STUB"].is_patched)
            self.assertIn("LINE-CASE", by_id)
            self.assertFalse(by_id["LINE-CASE"].is_patched)
        finally:
            shutil.rmtree(temp_dir)


if __name__ == "__main__":
    unittest.main()
