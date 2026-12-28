"""Smali pattern scanner and AST-like parser."""

import os
import re
from pathlib import Path
from typing import List, Optional, Sequence, Tuple, Iterator
import json

from .models import PatchRule, ScanFinding, Severity, PatchStrategy


CLASS_DEF_REGEX = re.compile(r"^\.class\s+.*?(L[a-zA-Z0-9_/$]+;)")
METHOD_DEF_REGEX = re.compile(
    r"^\.method\s+(?P<flags>(?:[a-z-]+\s+)*)(?P<name>[a-zA-Z0-9_$<>]+)\((?P<params>.*?)\)(?P<return>[a-zA-Z0-9_/$\[;]+)"
)
END_METHOD_REGEX = re.compile(r"^\.end\s+method")
INVOKE_REGEX = re.compile(r"^\s*invoke-(?:virtual|static|direct|super|interface)(?:/range)?\s+\{[^\}]*\},\s+(?P<target>.*)")

_SCALAR_CONST_RETURN_LITERAL = {
    PatchStrategy.STUB_RETURN_BOOL_TRUE: "0x1",
    PatchStrategy.STUB_RETURN_BOOL_FALSE: "0x0",
    PatchStrategy.STUB_RETURN_INT_ONE: "0x1",
    PatchStrategy.STUB_RETURN_INT_ZERO: "0x0",
}


def has_method_body(flags: str) -> bool:
    """Returns False for abstract or native Smali methods that have no Dalvik body."""
    flag_tokens = set(flags.split())
    return "abstract" not in flag_tokens and "native" not in flag_tokens


def _pattern_matches_target(pattern: str, class_desc: str, file_path: Path) -> bool:
    if class_desc and re.search(pattern, class_desc, re.IGNORECASE):
        return True
    if re.search(pattern, file_path.name, re.IGNORECASE):
        return True
    return False


def matches_class_pattern(
    pattern: str,
    class_desc: str,
    file_path: Path,
    exclude_pattern: Optional[str] = None,
) -> bool:
    """Checks if a rule's class regex matches and is not excluded."""
    if exclude_pattern and _pattern_matches_target(exclude_pattern, class_desc, file_path):
        return False
    if pattern == ".*":
        return True
    return _pattern_matches_target(pattern, class_desc, file_path)


def matches_method_signature(
    rule: PatchRule,
    method_name: str,
    return_type: str,
    method_params: str = "",
) -> bool:
    """Checks if a Smali method name, parameter list, and return type match a rule."""
    if not rule.target_method:
        return False
    if not re.search(f"^(?:{rule.target_method})$", method_name):
        return False
    if rule.target_params is not None and not re.search(
        f"^(?:{rule.target_params})$", method_params
    ):
        return False
    if rule.target_return_type and not re.search(f"^(?:{rule.target_return_type})$", return_type):
        return False
    return rule.is_compatible_with_return_type(return_type)


def extract_method_body_instructions(method_content: str) -> List[str]:
    """Extracts stripped executable instructions and register directives from a method block."""
    body: List[str] = []
    annotation_depth = 0
    in_param_block = False

    for raw_line in method_content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(".method") or stripped.startswith(".end method"):
            continue
        if stripped.startswith(".param"):
            in_param_block = True
            continue
        if stripped.startswith(".end param"):
            in_param_block = False
            continue
        if stripped.startswith(".annotation"):
            annotation_depth += 1
            continue
        if annotation_depth > 0:
            if stripped.startswith(".end annotation"):
                annotation_depth -= 1
            continue
        if in_param_block:
            continue
        if stripped.startswith((".line ", ".prologue", ".local ", ".end local", ".restart local")):
            continue
        body.append(stripped)

    return body


def is_method_already_patched(
    method_content: str,
    strategy: PatchStrategy,
    replacement_instructions: Optional[Sequence[str]] = None,
) -> bool:
    """Determines whether a Smali method body already matches the patched target state."""
    body = extract_method_body_instructions(method_content)

    if replacement_instructions:
        expected = [
            line.strip()
            for line in replacement_instructions
            if line.strip() and not line.strip().startswith("#")
        ]
        if not expected:
            return False
        if any(line.startswith((".locals", ".registers")) for line in expected):
            return body == expected
        exec_body = [line for line in body if not line.startswith((".locals", ".registers"))]
        return exec_body == expected

    exec_lines = [line for line in body if not line.startswith((".locals", ".registers"))]

    if strategy == PatchStrategy.STUB_RETURN_VOID:
        return exec_lines == ["return-void"]
    expected_literal = _SCALAR_CONST_RETURN_LITERAL.get(strategy)
    if expected_literal is not None:
        return (
            len(exec_lines) == 2
            and expected_literal in exec_lines[0]
            and ("const/4" in exec_lines[0] or "const" in exec_lines[0])
            and exec_lines[1].split()[0] == "return"
        )
    if strategy == PatchStrategy.STUB_RETURN_NULL:
        return (
            len(exec_lines) == 2
            and "0x0" in exec_lines[0]
            and ("const/4" in exec_lines[0] or "const" in exec_lines[0])
            and exec_lines[1].startswith("return-object")
        )

    return False


class SmaliScanner:
    """Scans Smali files for signature patterns and security/ad vulnerabilities."""

    def __init__(self, rules: Optional[List[PatchRule]] = None):
        if rules is None:
            rules_path = Path(__file__).parent / "rules.json"
            if rules_path.exists():
                with open(rules_path, "r", encoding="utf-8") as f:
                    raw_rules = json.load(f)
                    self.rules = [PatchRule.from_dict(r) for r in raw_rules]
            else:
                self.rules = []
        else:
            self.rules = rules

    def find_smali_files(self, target_dir: Path) -> List[Path]:
        """Finds all .smali files recursively under target_dir."""
        target_path = Path(target_dir)
        if not target_path.exists():
            return []
        if target_path.is_file():
            return [target_path] if target_path.suffix == ".smali" else []
        return sorted(list(target_path.rglob("*.smali")))

    def parse_class_name(self, content: str) -> Optional[str]:
        """Extracts class descriptor from smali content."""
        for line in content.splitlines():
            line_str = line.strip()
            if line_str.startswith(".class"):
                m = CLASS_DEF_REGEX.search(line_str)
                if m:
                    return m.group(1)
        return None

    def scan_file(self, file_path: Path) -> List[ScanFinding]:
        """Scans a single smali file against all configured rules."""
        findings: List[ScanFinding] = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return findings

        class_desc = self.parse_class_name(content) or ""
        lines = content.splitlines()

        current_method = None
        current_params = ""
        current_return_type = ""
        current_has_body = True
        method_lines: List[str] = []
        method_start_idx = 0

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()

            # Method header tracking
            m_def = METHOD_DEF_REGEX.match(stripped)
            if m_def:
                current_method = m_def.group("name")
                current_params = m_def.group("params")
                current_return_type = m_def.group("return")
                current_has_body = has_method_body(m_def.group("flags"))
                method_start_idx = idx
                method_lines = [stripped]
                continue

            if current_method:
                method_lines.append(stripped)
                if END_METHOD_REGEX.match(stripped):
                    # Finished method block (skip abstract/native methods with no bytecode body)
                    if current_has_body:
                        method_content = "\n".join(method_lines)
                        self._check_method_rules(
                            file_path=file_path,
                            class_desc=class_desc,
                            method_name=current_method,
                            method_params=current_params,
                            method_return_type=current_return_type,
                            method_start_idx=method_start_idx,
                            method_content=method_content,
                            findings=findings,
                        )
                    current_method = None
                    current_params = ""
                    current_return_type = ""
                    current_has_body = True
                    method_lines = []

            # Check line-level patterns (e.g. exit calls, signatures)
            self._check_line_rules(
                file_path=file_path,
                class_desc=class_desc,
                line_number=idx,
                line_str=stripped,
                findings=findings,
            )

        return findings

    def _check_method_rules(
        self,
        file_path: Path,
        class_desc: str,
        method_name: str,
        method_params: str,
        method_return_type: str,
        method_start_idx: int,
        method_content: str,
        findings: List[ScanFinding],
    ) -> None:
        """Checks method-level rules."""
        for rule in self.rules:
            if not rule.target_method:
                continue

            if not matches_class_pattern(
                rule.target_class_pattern,
                class_desc,
                file_path,
                rule.exclude_class_pattern,
            ):
                continue

            if not matches_method_signature(
                rule, method_name, method_return_type, method_params
            ):
                continue

            # Check if already patched
            is_patched = self._is_method_already_patched(
                method_content, rule.strategy, rule.replacement_instructions
            )

            findings.append(
                ScanFinding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    file_path=file_path,
                    line_number=method_start_idx,
                    matched_text=f"Method: {method_name}",
                    is_patched=is_patched,
                )
            )

    def _check_line_rules(
        self,
        file_path: Path,
        class_desc: str,
        line_number: int,
        line_str: str,
        findings: List[ScanFinding],
    ) -> None:
        """Checks single-line signature rules like System.exit or Process.killProcess."""
        for rule in self.rules:
            if rule.target_method or not rule.target_signature:
                continue

            if not matches_class_pattern(
                rule.target_class_pattern,
                class_desc,
                file_path,
                rule.exclude_class_pattern,
            ):
                continue

            # Check signature match
            if re.search(rule.target_signature, line_str):
                is_patched = line_str.startswith("# [PATCHED]") or line_str.startswith("#")
                findings.append(
                    ScanFinding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        file_path=file_path,
                        line_number=line_number,
                        matched_text=line_str,
                        is_patched=is_patched,
                    )
                )

    def _is_method_already_patched(
        self,
        method_content: str,
        strategy: PatchStrategy,
        replacement_instructions: Optional[Sequence[str]] = None,
    ) -> bool:
        """Determines if method already exhibits patched bytecode."""
        return is_method_already_patched(
            method_content, strategy, replacement_instructions
        )

    def scan_directory(self, target_dir: Path) -> Tuple[int, List[ScanFinding]]:
        """Scans all smali files in target directory and aggregates findings."""
        files = self.find_smali_files(target_dir)
        all_findings: List[ScanFinding] = []
        for f in files:
            all_findings.extend(self.scan_file(f))
        return len(files), all_findings
