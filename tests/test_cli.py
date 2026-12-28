"""Unit tests for patch engine CLI."""

import sys
from pathlib import Path

# Ensure repository root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from patch_engine.cli import main


class TestPatchCLI(unittest.TestCase):
    """Tests for CLI argument processing and exit codes."""

    def setUp(self):
        self.fixtures_dir = Path(__file__).parent / "fixtures"
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_cli_"))
        for f in self.fixtures_dir.glob("*.smali"):
            shutil.copy2(f, self.temp_dir / f.name)

    def tearDown(self):
        if self.temp_dir.exists():
            shutil.rmtree(self.temp_dir)

    def test_cli_scan(self):
        f = io.StringIO()
        with redirect_stdout(f):
            exit_code = main(["scan", str(self.temp_dir)])
        self.assertEqual(exit_code, 0)
        output = f.getvalue()
        self.assertIn("Smali Patch Audit Report", output)
        self.assertIn("PAIRIP-001", output)

    def test_cli_scan_json(self):
        f = io.StringIO()
        with redirect_stdout(f):
            exit_code = main(["scan", str(self.temp_dir), "--json"])
        self.assertEqual(exit_code, 0)
        output = f.getvalue()
        self.assertIn('"total_files_scanned":', output)

    def test_cli_patch_dry_run(self):
        f = io.StringIO()
        with redirect_stdout(f):
            exit_code = main(["patch", str(self.temp_dir), "--dry-run"])
        self.assertEqual(exit_code, 0)
        output = f.getvalue()
        self.assertIn("Dry Run", output)

    def test_cli_patch_and_verify(self):
        # Verification fails before patch
        f_pre = io.StringIO()
        with redirect_stdout(f_pre):
            pre_code = main(["verify", str(self.temp_dir)])
        self.assertEqual(pre_code, 1)

        # Patch execution
        report_path = self.temp_dir / "report.md"
        f_patch = io.StringIO()
        with redirect_stdout(f_patch):
            patch_code = main(["patch", str(self.temp_dir), "--report", str(report_path)])
        self.assertEqual(patch_code, 0)
        self.assertTrue(report_path.exists())

        # Verification passes after patch
        f_post = io.StringIO()
        with redirect_stdout(f_post):
            post_code = main(["verify", str(self.temp_dir)])
        self.assertEqual(post_code, 0)
        self.assertIn("VERIFICATION SUCCESS", f_post.getvalue())

    def test_cli_filtered_scan_and_rules_command(self):
        f_scan = io.StringIO()
        with redirect_stdout(f_scan):
            code = main(["scan", str(self.temp_dir), "--category", "anti-tamper", "--json"])
        self.assertEqual(code, 0)
        scan_data = json.loads(f_scan.getvalue())
        self.assertGreater(scan_data["total_findings"], 0)
        self.assertTrue(all(item["category"] == "anti-tamper" for item in scan_data["findings"]))

        f_rules = io.StringIO()
        with redirect_stdout(f_rules):
            rules_code = main(["rules", "--min-severity", "high", "--json"])
        self.assertEqual(rules_code, 0)
        rules_data = json.loads(f_rules.getvalue())
        self.assertGreater(len(rules_data), 0)
        self.assertTrue(all(r["severity"] in ("high", "critical") for r in rules_data))

    def test_cli_patch_diff_and_restore(self):
        f_diff = io.StringIO()
        with redirect_stdout(f_diff):
            diff_code = main(["patch", str(self.temp_dir), "--dry-run", "--diff"])
        self.assertEqual(diff_code, 0)
        self.assertIn("--- Diff (", f_diff.getvalue())

        # Apply live patch then restore via CLI with report
        with redirect_stdout(io.StringIO()):
            main(["patch", str(self.temp_dir)])

        restore_report_path = self.temp_dir / "reports" / "restore.json"
        f_restore = io.StringIO()
        with redirect_stdout(f_restore):
            restore_code = main([
                "restore",
                str(self.temp_dir),
                "--report",
                str(restore_report_path),
                "--json",
            ])
        self.assertEqual(restore_code, 0)
        self.assertTrue(restore_report_path.exists())
        restore_data = json.loads(f_restore.getvalue())
        self.assertGreater(restore_data["restored_count"], 0)
        self.assertEqual(len(list(self.temp_dir.glob("*.smali.bak"))), 0)
        saved_restore = json.loads(restore_report_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_restore["restored_count"], restore_data["restored_count"])

        # Verify should fail again after restore
        with redirect_stdout(io.StringIO()):
            verify_code = main(["verify", str(self.temp_dir)])
        self.assertEqual(verify_code, 1)

    def test_cli_missing_rules_file_returns_error(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["--rules", str(self.temp_dir / "missing.json"), "rules"])
        self.assertEqual(code, 1)
        self.assertIn("Rules file not found", err.getvalue())

    def test_cli_verify_json_and_missing_target_error(self):
        f_fail = io.StringIO()
        with redirect_stdout(f_fail):
            fail_code = main(["verify", str(self.temp_dir), "--json"])
        self.assertEqual(fail_code, 1)
        fail_data = json.loads(f_fail.getvalue())
        self.assertFalse(fail_data["passed"])
        self.assertGreater(fail_data["unpatched_findings"], 0)

        # Missing target must return exit code 1 with error on stderr
        err = io.StringIO()
        with redirect_stderr(err):
            missing_code = main(["verify", str(self.temp_dir / "nonexistent")])
        self.assertEqual(missing_code, 1)
        self.assertIn("Target path not found", err.getvalue())

    def test_cli_patch_json_and_rules_validate(self):
        f_patch = io.StringIO()
        with redirect_stdout(f_patch):
            patch_code = main(["patch", str(self.temp_dir), "--dry-run", "--json"])
        self.assertEqual(patch_code, 0)
        patch_data = json.loads(f_patch.getvalue())
        self.assertTrue(patch_data["dry_run"])
        self.assertGreater(patch_data["total_changes"], 0)

        f_val = io.StringIO()
        with redirect_stdout(f_val):
            val_code = main(["rules", "--validate", "--json"])
        self.assertEqual(val_code, 0)
        val_data = json.loads(f_val.getvalue())
        self.assertTrue(val_data["valid"])
        self.assertGreater(val_data["rule_count"], 0)

        bad_rules = self.temp_dir / "invalid_rules.json"
        bad_rules.write_text(
            '[{"rule_id": "BAD", "name": "Bad", "target_class_pattern": "[", "target_method": "init"}]',
            encoding="utf-8",
        )
        err = io.StringIO()
        with redirect_stderr(err):
            bad_code = main(["--rules", str(bad_rules), "rules", "--validate"])
        self.assertEqual(bad_code, 1)
        self.assertIn("invalid target_class_pattern", err.getvalue())

    def test_cli_exclude_rule_scan_fail_on_unpatched_and_reports(self):
        scan_report_path = self.temp_dir / "reports" / "scan.md"
        scan_out = io.StringIO()
        with redirect_stdout(scan_out):
            fail_scan_code = main([
                "scan",
                str(self.temp_dir),
                "--fail-on-unpatched",
                "--exclude-rule",
                "PAIRIP-002",
                "--report",
                str(scan_report_path),
            ])
        self.assertEqual(fail_scan_code, 1)
        self.assertTrue(scan_report_path.exists())
        scan_md = scan_report_path.read_text(encoding="utf-8")
        self.assertNotIn("PAIRIP-002", scan_md)
        self.assertIn("PAIRIP-001", scan_md)

        with redirect_stdout(io.StringIO()):
            main(["patch", str(self.temp_dir), "--exclude-rule", "PAIRIP-002"])

        verify_report_path = self.temp_dir / "reports" / "verify.md"
        verify_out = io.StringIO()
        with redirect_stdout(verify_out):
            verify_code = main([
                "verify",
                str(self.temp_dir),
                "--exclude-rule",
                "PAIRIP-002",
                "--report",
                str(verify_report_path),
            ])
        self.assertEqual(verify_code, 0)
        self.assertTrue(verify_report_path.exists())
        self.assertIn("# Smali Verification Report", verify_report_path.read_text(encoding="utf-8"))

        # Scan with --fail-on-unpatched and same exclusion now succeeds with exit code 0
        with redirect_stdout(io.StringIO()):
            pass_scan_code = main([
                "scan",
                str(self.temp_dir),
                "--fail-on-unpatched",
                "--exclude-rule",
                "PAIRIP-002",
            ])
        self.assertEqual(pass_scan_code, 0)


if __name__ == "__main__":
    unittest.main()
