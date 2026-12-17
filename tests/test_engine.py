"""Unit tests for PatchEngine orchestrator."""

import sys
from pathlib import Path

# Ensure repository root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import shutil
import tempfile
import unittest

from patch_engine.engine import PatchEngine
from patch_engine.models import RuleValidationError, Severity


class TestPatchEngine(unittest.TestCase):
    """Tests for PatchEngine workflows (scan, patch, verify, dry-run, backup)."""

    def setUp(self):
        self.fixtures_dir = Path(__file__).parent / "fixtures"
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_smali_patch_"))
        # Copy fixtures to temp dir
        for f in self.fixtures_dir.glob("*.smali"):
            shutil.copy2(f, self.temp_dir / f.name)

        self.engine = PatchEngine()

    def tearDown(self):
        if self.temp_dir.exists():
            shutil.rmtree(self.temp_dir)

    def test_scan_unpatched_directory(self):
        report = self.engine.scan(self.temp_dir)
        self.assertGreater(report.total_files_scanned, 0)
        self.assertGreater(report.total_findings, 0)
        self.assertGreater(report.unpatched_findings, 0)
        self.assertTrue(report.dry_run)

    def test_dry_run_patch(self):
        report = self.engine.patch(self.temp_dir, dry_run=True, backup=False)
        self.assertTrue(report.dry_run)
        self.assertGreater(len(report.results), 0)

        # Ensure no .bak files were created
        bak_files = list(self.temp_dir.glob("*.bak"))
        self.assertEqual(len(bak_files), 0)

        # Verification should fail because files were not actually modified
        self.assertFalse(self.engine.verify(self.temp_dir))

    def test_live_patch_and_verify(self):
        # Initial verification fails
        self.assertFalse(self.engine.verify(self.temp_dir))

        # Apply live patch with backup
        report = self.engine.patch(self.temp_dir, dry_run=False, backup=True)
        self.assertFalse(report.dry_run)
        self.assertGreater(report.total_changes, 0)

        # Verify backup files created
        bak_files = list(self.temp_dir.glob("*.bak"))
        self.assertGreater(len(bak_files), 0)

        # Verification should now pass
        self.assertTrue(self.engine.verify(self.temp_dir))

    def test_missing_rules_file_raises_error(self):
        missing = self.temp_dir / "nonexistent_rules.json"
        with self.assertRaises(FileNotFoundError):
            PatchEngine(missing)

    def test_filtered_scan_patch_and_verify(self):
        # Scan only anti-tamper rules
        scan_report = self.engine.scan(self.temp_dir, categories=["anti-tamper"])
        self.assertGreater(scan_report.total_findings, 0)
        self.assertTrue(all(f.category == "anti-tamper" for f in scan_report.findings))

        # Patch only critical severity rules
        patch_report = self.engine.patch(
            self.temp_dir, dry_run=False, backup=True, min_severity=Severity.CRITICAL
        )
        self.assertGreater(patch_report.total_changes, 0)

        # Anti-tamper verification passes, while overall (including adware) still fails
        self.assertTrue(self.engine.verify(self.temp_dir, categories=["anti-tamper"]))
        self.assertFalse(self.engine.verify(self.temp_dir))

    def test_restore_dry_run_keep_and_cleanup(self):
        orig_gma = (self.temp_dir / "MobileAdsInitializer.smali").read_text(encoding="utf-8")

        # Patch and verify backups exist
        self.engine.patch(self.temp_dir, dry_run=False, backup=True)
        self.assertTrue(self.engine.verify(self.temp_dir))

        # Dry run restore does not alter patched files or remove backups
        dry_restore = self.engine.restore(self.temp_dir, dry_run=True)
        self.assertGreater(dry_restore.backups_found, 0)
        self.assertEqual(dry_restore.restored_count, dry_restore.backups_found)
        self.assertTrue(self.engine.verify(self.temp_dir))

        # Live restore keeping backups
        keep_restore = self.engine.restore(self.temp_dir, keep_backups=True)
        self.assertEqual(keep_restore.restored_count, dry_restore.backups_found)
        self.assertGreater(len(list(self.temp_dir.glob("*.smali.bak"))), 0)
        self.assertEqual(
            (self.temp_dir / "MobileAdsInitializer.smali").read_text(encoding="utf-8"),
            orig_gma,
        )
        self.assertFalse(self.engine.verify(self.temp_dir))

        # Patch again and live restore removing backups
        self.engine.patch(self.temp_dir, dry_run=False, backup=True)
        clean_restore = self.engine.restore(self.temp_dir, keep_backups=False)
        self.assertGreater(clean_restore.restored_count, 0)
        self.assertEqual(len(list(self.temp_dir.glob("*.smali.bak"))), 0)
        self.assertFalse(self.engine.verify(self.temp_dir))

    def test_missing_target_directory_raises_file_not_found(self):
        missing_dir = self.temp_dir / "does_not_exist"
        with self.assertRaises(FileNotFoundError):
            self.engine.scan(missing_dir)
        with self.assertRaises(FileNotFoundError):
            self.engine.patch(missing_dir)
        with self.assertRaises(FileNotFoundError):
            self.engine.verify(missing_dir)
        with self.assertRaises(FileNotFoundError):
            self.engine.verify_report(missing_dir)

    def test_invalid_rules_json_raises_rule_validation_error(self):
        bad_json = self.temp_dir / "bad_rules.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(RuleValidationError):
            PatchEngine(bad_json)

        non_list = self.temp_dir / "non_list_rules.json"
        non_list.write_text('{"rule_id": "X"}', encoding="utf-8")
        with self.assertRaises(RuleValidationError):
            PatchEngine(non_list)

    def test_verify_report_details(self):
        pre_report = self.engine.verify_report(self.temp_dir)
        self.assertFalse(pre_report.passed)
        self.assertGreater(pre_report.unpatched_findings, 0)

        self.engine.patch(self.temp_dir, dry_run=False, backup=False)
        post_report = self.engine.verify_report(self.temp_dir)
        self.assertTrue(post_report.passed)
        self.assertEqual(post_report.unpatched_findings, 0)

    def test_exclude_rule_ids_filters_scan_patch_and_verify(self):
        scan_report = self.engine.scan(
            self.temp_dir, exclude_rule_ids=["PAIRIP-002", "GMA-001"]
        )
        found_ids = {f.rule_id for f in scan_report.findings}
        self.assertNotIn("PAIRIP-002", found_ids)
        self.assertNotIn("GMA-001", found_ids)
        self.assertIn("PAIRIP-001", found_ids)

        self.engine.patch(
            self.temp_dir,
            dry_run=False,
            backup=False,
            exclude_rule_ids=["PAIRIP-002"],
        )
        # Verification excluding PAIRIP-002 passes while full verify fails on exit calls
        self.assertTrue(
            self.engine.verify(self.temp_dir, exclude_rule_ids=["PAIRIP-002"])
        )
        self.assertFalse(self.engine.verify(self.temp_dir))


if __name__ == "__main__":
    unittest.main()
