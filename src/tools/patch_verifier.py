"""Restricted single-file patch construction and independent static checks."""
import ast
import base64
import copy
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..scanning import QualityAgent, SecretAgent, SecurityAgent, correlate
from ..scope import OriginalSource, normalize_python, valid_relative
from ..state import PatchResult, Status
from .ast_parser import parse_python
from .bindings import LexicalBindings
from .patch_bytes import export_diff, replace_source_line, verify_export
from .sql_binding import sqlite_parameters


def verify_patch_syntax(original_code, patched_code, finding_kind=None):
    if not patched_code.strip():
        return False, "Empty replacement."
    try:
        tree = ast.parse(patched_code)
        compile(tree, "<patch>", "exec", dont_inherit=True)
    except (SyntaxError, ValueError, TypeError, RecursionError, OverflowError) as error:
        return False, f"{type(error).__name__}: proposed Python did not compile."
    if finding_kind and any(
        usage.kind == finding_kind for usage in parse_python(patched_code).dangerous_usages
    ):
        return False, f"Vulnerable node still present: {finding_kind}"
    if original_code == patched_code:
        return False, "Replacement leaves the source unchanged."
    return True, "Remediated and Syntax Valid" if finding_kind else "Syntax Valid"


@dataclass(frozen=True)
class Edit:
    path: str
    start: int
    end: int
    expected: str
    replacement: str


def structural_checks(original, changed):
    before = ast.parse(original)
    after = ast.parse(changed)
    declarations = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    def interfaces(tree):
        return Counter(
            (type(node).__name__, node.name, ast.dump(node.args) if hasattr(node, "args") else "")
            for node in ast.walk(tree) if isinstance(node, declarations)
        )
    if interfaces(before) != interfaces(after):
        return "Function or class declarations or signatures changed."
    before_nodes = sum(isinstance(node, ast.stmt) for node in ast.walk(before))
    after_nodes = sum(isinstance(node, ast.stmt) for node in ast.walk(after))
    if before_nodes > after_nodes or not after_nodes:
        return "The proposal removes statements or leaves an empty program."
    return ""


def authorized_transformation(original, changed, target):
    before, after = ast.parse(original), ast.parse(changed)
    candidates = [
        item for item in ast.walk(before) if isinstance(item, ast.Call)
        and item.lineno == target.line_number and item.col_offset + 1 == target.column
    ]
    if len(candidates) != 1:
        return False
    call = candidates[0]
    if target.rule_id == "B501":
        for keyword in call.keywords:
            if (keyword.arg == "verify" and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is False):
                keyword.value = ast.Constant(True)
                return ast.dump(before) == ast.dump(after)
    if target.rule_id == "B307":
        original_func = call.func
        bindings = LexicalBindings(before)
        for module, method in (("ast", "literal_eval"), ("json", "loads")):
            binding = bindings.binding(module, call)
            if binding and binding.qualified == module:
                call.func = ast.Attribute(ast.Name(module, ast.Load()), method, ast.Load())
                if ast.dump(before) == ast.dump(after):
                    return True
        call.func = original_func
    if target.rule_id == "B608":
        parameters = sqlite_parameters(before, call)
        if parameters:
            query, values = parameters
            call.args = [ast.Constant(query), ast.Tuple(copy.deepcopy(values), ast.Load())]
            return ast.dump(before) == ast.dump(after)
    return False


class VerificationAgent:
    name = "Independent verification"
    responsibility = "Check authorized edits, Python structure and fresh deterministic scanner results."

    def run(self, edit, target, original, baseline, redact, limits, deadline, blocks, *, original_source=None):
        result = PatchResult(
            finding_id=target.id, target_file=target.file_path, mode="deterministic",
            remediation_explanation=target.remediation, status="rejected",
        )
        if (not valid_relative(edit.path) or edit.path != target.file_path
                or PurePosixPath(edit.path).suffix.lower() != ".py"):
            result.checks.append("Unauthorized target path.")
            return result, []
        lines = original.split("\n")
        # One same-line substitution, preserving exact leading whitespace and line endings.
        if (edit.start != edit.end or edit.start != target.line_number or not 1 <= edit.start <= len(lines)
                or edit.expected != lines[edit.start - 1]):
            result.checks.append("Edit is stale or outside the authorized finding line.")
            return result, []
        replacement = edit.replacement
        expected_indent = edit.expected[:len(edit.expected) - len(edit.expected.lstrip())]
        actual_indent = replacement[:len(replacement) - len(replacement.lstrip())]
        if not replacement.strip() or "\n" in replacement or "\r" in replacement or actual_indent != expected_indent:
            result.checks.append("Empty, multiline or differently indented replacements are rejected.")
            return result, []
        lines[edit.start - 1] = replacement
        changed = "\n".join(lines)
        if redact(replacement) != replacement or original == changed:
            result.checks.append("Proposal is unchanged or contains credential-like material.")
            return result, []
        result.checks.append("Exact original line and authorized path verified.")
        valid, message = verify_patch_syntax(original, changed)
        if not valid:
            result.status = "invalid"
            result.checks.append(message)
            return result, []
        result.is_valid_syntax = True
        result.checks.append(message)
        try:
            destructive = structural_checks(original, changed)
        except (SyntaxError, RecursionError):
            destructive = "Original syntax could not be used for structural comparison."
        if destructive:
            result.checks.append(destructive)
            return result, []
        result.checks.append("Declarations, signatures and statement count preserved.")
        if not authorized_transformation(original, changed, target):
            result.checks.append(
                "SQL edit must use the identified SQLite qmark style and preserve the ordered value bindings."
                if target.rule_id == "B608" else "Proposal differs from the supported targeted transformation."
            )
            return result, []
        source = original_source or OriginalSource(original.encode("utf-8"), "utf-8")
        try:
            if normalize_python(source.data, source.encoding) != original:
                raise ValueError("Stale byte snapshot.")
            candidate = replace_source_line(source, edit.start, replacement)
            if normalize_python(candidate, source.encoding) != changed:
                raise ValueError("Export changed unexpected bytes.")
            exported = export_diff(edit.path, source.data, candidate)
            preview = exported.decode(source.encoding).replace("\r\n", "\n")
            if redact(preview) != preview or redact(edit.path) != edit.path:
                raise ValueError("Credential-like content in the export.")
            if not verify_export(source.data, candidate, exported):
                raise ValueError("Export did not reproduce the candidate.")
        except (OSError, ValueError, IndexError):
            result.applicability = "not applicable"
            result.checks.append("The exported patch could not be replayed safely against the original bytes.")
            return result, []
        result.applicability = "applicable"
        result.checks.append("Export replayed against original bytes in an isolated temporary directory.")
        snapshot = {edit.path: changed}
        stages = [agent.run(snapshot, redact, limits, deadline)
                  for agent in (SecurityAgent(), QualityAgent(), SecretAgent())]
        tools = [tool for stage in stages for tool in stage.tools]
        if any(stage.status != Status.SUCCESS for stage in stages) or not tools:
            result.status = "incomplete"
            result.checks.append("Required verification scanners did not all complete.")
            return result, tools
        after = correlate(item for stage in stages for item in stage.findings)
        # Lines are stable by construction. Compare detection coordinates rather than
        # descriptions, which can change when an unrelated column moves.
        if any(item.rule_id == target.rule_id and item.line_number == target.line_number for item in after):
            result.checks.append("Targeted rule remains on the patched line.")
            return result, tools
        def evidence(items):
            return Counter((item.line_number, item.category, item.rule_id)
                           for item in items if item.category != "quality" or blocks(item))
        introduced = evidence(after) - evidence(baseline)
        if introduced:
            result.introduced_rules = sorted({rule for _, _, rule in introduced if rule})
            result.checks.append("Fresh scans detected new security or blocking quality findings.")
            return result, tools
        result.status = "static verified"
        result.diff = preview
        result.patch_bytes_b64 = base64.b64encode(exported).decode("ascii")
        result.checks.append("Targeted rule absent on the patched line and no new blocking findings detected.")
        return result, tools
