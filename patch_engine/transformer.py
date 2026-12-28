"""Smali bytecode transformation engine."""

import difflib
import re
from pathlib import Path
from typing import List, Optional, Tuple

from .models import PatchRule, PatchResult, PatchStrategy
from .scanner import (
    METHOD_DEF_REGEX,
    END_METHOD_REGEX,
    CLASS_DEF_REGEX,
    has_method_body,
    is_method_already_patched,
    matches_class_pattern,
    matches_method_signature,
)

_STUB_BODIES = {
    PatchStrategy.STUB_RETURN_VOID: [
        "    .locals 0",
        "",
        "    # [PATCHED: Ad/tamper routine stubbed]",
        "    return-void",
    ],
    PatchStrategy.STUB_RETURN_BOOL_TRUE: [
        "    .locals 1",
        "",
        "    # [PATCHED: Integrity check forced true]",
        "    const/4 v0, 0x1",
        "    return v0",
    ],
    PatchStrategy.STUB_RETURN_BOOL_FALSE: [
        "    .locals 1",
        "",
        "    # [PATCHED: Feature forced false]",
        "    const/4 v0, 0x0",
        "    return v0",
    ],
    PatchStrategy.STUB_RETURN_INT_ZERO: [
        "    .locals 1",
        "",
        "    # [PATCHED: Integer return forced 0]",
        "    const/4 v0, 0x0",
        "    return v0",
    ],
    PatchStrategy.STUB_RETURN_INT_ONE: [
        "    .locals 1",
        "",
        "    # [PATCHED: Integer return forced 1]",
        "    const/4 v0, 0x1",
        "    return v0",
    ],
    PatchStrategy.STUB_RETURN_NULL: [
        "    .locals 1",
        "",
        "    # [PATCHED: Object return stubbed to null]",
        "    const/4 v0, 0x0",
        "    return-object v0",
    ],
}


class SmaliTransformer:
    """Applies bytecode transformations according to patch rules."""

    def __init__(self, rules: List[PatchRule]):
        self.rules = rules

    def transform_content(self, content: str, file_path: Path) -> Tuple[str, List[PatchResult]]:
        """Transforms smali source code according to matched rules."""
        results: List[PatchResult] = []
        new_content = content
        class_desc = self._extract_class_desc(new_content)

        for rule in self.rules:
            # Check class match
            if not self._class_matches(rule, class_desc, file_path):
                continue

            if rule.target_method:
                new_content, res = self._apply_method_rule(new_content, rule, file_path)
                if res:
                    results.append(res)
            elif rule.target_signature:
                new_content, res = self._apply_line_signature_rule(new_content, rule, file_path)
                if res:
                    results.append(res)

        return new_content, results

    def _class_matches(self, rule: PatchRule, class_desc: str, file_path: Path) -> bool:
        return matches_class_pattern(
            rule.target_class_pattern,
            class_desc,
            file_path,
            rule.exclude_class_pattern,
        )

    def _extract_class_desc(self, content: str) -> str:
        for line in content.splitlines():
            line_str = line.strip()
            if line_str.startswith(".class"):
                m = CLASS_DEF_REGEX.search(line_str)
                if m:
                    return m.group(1)
        return ""

    def _apply_method_rule(
        self, content: str, rule: PatchRule, file_path: Path
    ) -> Tuple[str, Optional[PatchResult]]:
        has_trailing_newline = content.endswith("\n")
        lines = content.splitlines()
        output_lines: List[str] = []
        in_target_method = False
        method_lines: List[str] = []
        method_name = ""
        matched_methods: List[str] = []
        changes_count = 0

        for line in lines:
            stripped = line.strip()
            m_def = METHOD_DEF_REGEX.match(stripped)

            if m_def:
                candidate_name = m_def.group("name")
                candidate_params = m_def.group("params")
                candidate_return = m_def.group("return")
                if has_method_body(m_def.group("flags")) and matches_method_signature(
                    rule, candidate_name, candidate_return, candidate_params
                ):
                    in_target_method = True
                    method_name = candidate_name
                    method_lines = [line]
                    continue

            if in_target_method:
                method_lines.append(line)
                if END_METHOD_REGEX.match(stripped):
                    in_target_method = False
                    orig_method_block = "\n".join(method_lines)
                    if is_method_already_patched(
                        orig_method_block, rule.strategy, rule.replacement_instructions
                    ):
                        output_lines.extend(method_lines)
                    else:
                        patched_method_block = self._generate_stubbed_method(
                            method_lines, rule.strategy, rule.replacement_instructions
                        )
                        if orig_method_block != patched_method_block:
                            changes_count += 1
                            matched_methods.append(method_name)
                        output_lines.extend(patched_method_block.splitlines())
                    method_lines = []
                continue

            output_lines.append(line)

        new_content = "\n".join(output_lines)
        if has_trailing_newline:
            new_content += "\n"
        if changes_count > 0:
            diff_text = "\n".join(
                difflib.unified_diff(
                    lines,
                    output_lines,
                    fromfile=f"a/{file_path.name}",
                    tofile=f"b/{file_path.name}",
                    lineterm="",
                )
            )
            if len(matched_methods) == 1:
                summary_msg = f"Stubbed method '{matched_methods[0]}' using strategy '{rule.strategy.value}'"
            else:
                method_list = ", ".join(matched_methods)
                summary_msg = (
                    f"Stubbed {len(matched_methods)} methods ({method_list}) "
                    f"using strategy '{rule.strategy.value}'"
                )
            result = PatchResult(
                file_path=file_path,
                rule_id=rule.rule_id,
                success=True,
                changes_made=changes_count,
                message=summary_msg,
                diff=diff_text,
            )
            return new_content, result

        return content, None

    def _generate_stubbed_method(
        self,
        method_lines: List[str],
        strategy: PatchStrategy,
        custom_instructions: Optional[List[str]] = None,
    ) -> str:
        """Generates a clean stubbed replacement method body."""
        header_line = method_lines[0]
        end_line = method_lines[-1]

        # Preserve method-level annotations while skipping .param-scoped annotations.
        annotations: List[str] = []
        annotation_depth = 0
        skip_param_annotation = False
        just_saw_param = False
        for l in method_lines[1:-1]:
            s = l.strip()
            if s.startswith(".param"):
                just_saw_param = True
                continue
            if s.startswith(".end param"):
                just_saw_param = False
                continue

            if s.startswith(".annotation"):
                if annotation_depth == 0 and just_saw_param:
                    skip_param_annotation = True
                annotation_depth += 1
                if not skip_param_annotation:
                    annotations.append(l)
                continue

            if annotation_depth > 0:
                if not skip_param_annotation:
                    annotations.append(l)
                if s.startswith(".end annotation"):
                    annotation_depth -= 1
                    if annotation_depth == 0:
                        skip_param_annotation = False
                continue

            if s and not s.startswith("#"):
                just_saw_param = False

        if custom_instructions:
            stub_body = custom_instructions
        elif strategy in _STUB_BODIES:
            stub_body = _STUB_BODIES[strategy]
        else:
            return "\n".join(method_lines)

        result_lines = [header_line]
        if annotations:
            result_lines.extend(annotations)
        result_lines.extend(stub_body)
        result_lines.append(end_line)
        return "\n".join(result_lines)

    def _apply_line_signature_rule(
        self, content: str, rule: PatchRule, file_path: Path
    ) -> Tuple[str, Optional[PatchResult]]:
        has_trailing_newline = content.endswith("\n")
        lines = content.splitlines()
        output_lines: List[str] = []
        changes = 0
        comment_tag = (
            "commented"
            if rule.strategy == PatchStrategy.COMMENT_INVOCATION
            else "neutralized"
        )

        for line in lines:
            stripped = line.strip()
            if re.search(rule.target_signature, stripped) and not stripped.startswith("#"):
                indent = line[: len(line) - len(line.lstrip())]
                commented_line = f"{indent}# [PATCHED: {comment_tag}] {stripped}"
                output_lines.append(commented_line)
                changes += 1
            else:
                output_lines.append(line)

        if changes > 0:
            diff_text = "\n".join(
                difflib.unified_diff(
                    lines, output_lines, fromfile=f"a/{file_path.name}", tofile=f"b/{file_path.name}", lineterm=""
                )
            )
            new_content = "\n".join(output_lines)
            if has_trailing_newline:
                new_content += "\n"
            return new_content, PatchResult(
                file_path=file_path,
                rule_id=rule.rule_id,
                success=True,
                changes_made=changes,
                message=f"Neutralized {changes} matching signature line(s)",
                diff=diff_text,
            )

        return content, None
