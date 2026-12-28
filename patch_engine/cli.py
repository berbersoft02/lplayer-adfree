"""CLI entrypoint for smali patch engine."""

import argparse
import json
import sys
from pathlib import Path

from .engine import PatchEngine
from .models import RuleValidationError, Severity


def _add_filter_arguments(subparser: argparse.ArgumentParser) -> None:
    """Adds shared rule-filtering CLI options to a subparser."""
    subparser.add_argument(
        "--category",
        action="append",
        dest="categories",
        default=None,
        help="Filter rules by category (repeatable, e.g. --category anti-tamper)",
    )
    subparser.add_argument(
        "--rule",
        action="append",
        dest="rule_ids",
        default=None,
        help="Filter by specific rule ID (repeatable, e.g. --rule PAIRIP-001)",
    )
    subparser.add_argument(
        "--exclude-rule",
        action="append",
        dest="exclude_rule_ids",
        default=None,
        help="Exclude specific rule ID (repeatable, e.g. --exclude-rule TELEMETRY-001)",
    )
    subparser.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        default=None,
        help="Minimum rule severity threshold",
    )


def _write_report_file(report: object, report_path: Path, is_json_stdout: bool) -> None:
    """Writes a report object as JSON (.json) or Markdown to disk."""
    out_path = Path(report_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.suffix.lower() == ".json":
        out_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    else:
        out_path.write_text(report.to_markdown(), encoding="utf-8")
    if not is_json_stdout:
        print(f"Report saved to {out_path}")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patch_engine",
        description="Automated Smali Patch Engine for LPlayer Ad-Free Mod & Integrity Bypass",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Path to custom rules JSON file",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan smali directory for targets")
    scan_parser.add_argument("target", type=Path, help="Directory or file containing .smali to scan")
    scan_parser.add_argument("--report", type=Path, default=None, help="Save scan report to Markdown or JSON file")
    scan_parser.add_argument(
        "--fail-on-unpatched",
        action="store_true",
        help="Exit with code 1 if unpatched findings are detected",
    )
    scan_parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    _add_filter_arguments(scan_parser)

    # Patch command
    patch_parser = subparsers.add_parser("patch", help="Apply smali patches")
    patch_parser.add_argument("target", type=Path, help="Directory or file containing .smali to patch")
    patch_parser.add_argument("--dry-run", action="store_true", help="Simulate patches without modifying files")
    patch_parser.add_argument("--no-backup", action="store_true", help="Do not create .bak backup files")
    patch_parser.add_argument("--diff", action="store_true", help="Print unified diffs for matched transformations")
    patch_parser.add_argument("--report", type=Path, default=None, help="Save report to Markdown or JSON file")
    patch_parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    _add_filter_arguments(patch_parser)

    # Verify command
    verify_parser = subparsers.add_parser("verify", help="Verify that no unpatched threats remain")
    verify_parser.add_argument("target", type=Path, help="Directory or file containing .smali to verify")
    verify_parser.add_argument("--report", type=Path, default=None, help="Save verification report to Markdown or JSON file")
    verify_parser.add_argument("--json", action="store_true", help="Output verification report in JSON format")
    _add_filter_arguments(verify_parser)

    # Restore command
    restore_parser = subparsers.add_parser("restore", help="Restore .smali files from .bak backups")
    restore_parser.add_argument("target", type=Path, help="Directory or file containing .smali.bak backups")
    restore_parser.add_argument("--keep-backups", action="store_true", help="Keep .bak files after restoring")
    restore_parser.add_argument("--dry-run", action="store_true", help="Preview backups that would be restored")
    restore_parser.add_argument("--report", type=Path, default=None, help="Save restore report to Markdown or JSON file")
    restore_parser.add_argument("--json", action="store_true", help="Output results in JSON format")

    # Rules command
    rules_parser = subparsers.add_parser("rules", help="List configured patch rules")
    rules_parser.add_argument("--json", action="store_true", help="Output rules in JSON format")
    rules_parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate rule schema, regex patterns, and strategy compatibility",
    )
    _add_filter_arguments(rules_parser)

    return parser


def main(args=None) -> int:
    parser = create_parser()
    parsed_args = parser.parse_args(args)

    try:
        engine = PatchEngine(parsed_args.rules)
    except (FileNotFoundError, RuleValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    categories = getattr(parsed_args, "categories", None)
    rule_ids = getattr(parsed_args, "rule_ids", None)
    exclude_rule_ids = getattr(parsed_args, "exclude_rule_ids", None)
    min_severity_val = getattr(parsed_args, "min_severity", None)
    min_severity = Severity(min_severity_val) if min_severity_val else None

    if parsed_args.command == "scan":
        try:
            report = engine.scan(
                parsed_args.target,
                categories=categories,
                rule_ids=rule_ids,
                min_severity=min_severity,
                exclude_rule_ids=exclude_rule_ids,
            )
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        is_json = getattr(parsed_args, "json", False)
        if parsed_args.report:
            _write_report_file(report, parsed_args.report, is_json)
        if is_json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())
        if getattr(parsed_args, "fail_on_unpatched", False) and report.unpatched_findings > 0:
            return 1
        return 0

    elif parsed_args.command == "patch":
        try:
            report = engine.patch(
                target_dir=parsed_args.target,
                dry_run=parsed_args.dry_run,
                backup=not parsed_args.no_backup,
                categories=categories,
                rule_ids=rule_ids,
                min_severity=min_severity,
                exclude_rule_ids=exclude_rule_ids,
            )
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        is_json = getattr(parsed_args, "json", False)
        if parsed_args.report:
            _write_report_file(report, parsed_args.report, is_json)

        if is_json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())
            if parsed_args.diff:
                for result in report.results:
                    if result.diff:
                        print(f"\n--- Diff ({result.rule_id}) ---\n{result.diff}")
        return 0

    elif parsed_args.command == "verify":
        try:
            report = engine.verify_report(
                parsed_args.target,
                categories=categories,
                rule_ids=rule_ids,
                min_severity=min_severity,
                exclude_rule_ids=exclude_rule_ids,
            )
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        is_json = getattr(parsed_args, "json", False)
        if parsed_args.report:
            _write_report_file(report, parsed_args.report, is_json)

        if is_json:
            print(json.dumps(report.to_dict(), indent=2))
            return 0 if report.passed else 1

        if report.passed:
            print(f"VERIFICATION SUCCESS: All files in '{parsed_args.target}' are clean and properly patched.")
            return 0

        print(
            f"VERIFICATION FAILED: {report.unpatched_findings} unpatched finding(s) "
            f"detected in '{parsed_args.target}'."
        )
        for finding in report.unpatched_findings_list:
            print(
                f"  - [{finding.severity.value.upper()}] {finding.rule_id} "
                f"in {finding.file_path.name}:{finding.line_number} ({finding.matched_text})"
            )
        return 1

    elif parsed_args.command == "restore":
        report = engine.restore(
            target_dir=parsed_args.target,
            keep_backups=parsed_args.keep_backups,
            dry_run=parsed_args.dry_run,
        )
        is_json = getattr(parsed_args, "json", False)
        if parsed_args.report:
            _write_report_file(report, parsed_args.report, is_json)
        if is_json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())
        failed = any(not r.success for r in report.results)
        return 1 if failed else 0

    elif parsed_args.command == "rules":
        active_rules = engine.filter_rules(
            categories=categories,
            rule_ids=rule_ids,
            min_severity=min_severity,
            exclude_rule_ids=exclude_rule_ids,
        )
        if getattr(parsed_args, "validate", False):
            if getattr(parsed_args, "json", False):
                print(
                    json.dumps(
                        {
                            "valid": True,
                            "rule_count": len(active_rules),
                            "rule_ids": [r.rule_id for r in active_rules],
                        },
                        indent=2,
                    )
                )
            else:
                print(f"RULES VALIDATION SUCCESS: {len(active_rules)} rule(s) validated.")
            return 0

        if getattr(parsed_args, "json", False):
            print(json.dumps([r.to_dict() for r in active_rules], indent=2))
        else:
            print("| Rule ID | Severity | Category | Strategy | Name |")
            print("| :--- | :--- | :--- | :--- | :--- |")
            for r in active_rules:
                print(
                    f"| `{r.rule_id}` | {r.severity.value.upper()} | {r.category} | `{r.strategy.value}` | {r.name} |"
                )
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
