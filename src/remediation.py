"""Read-only remediation guidance and bounded edit synthesis."""
import ast
import re
import time

from .advisory import PATCH_PROMPT, PatchAdvice
from .state import PatchResult
from .tools.patch_verifier import Edit, VerificationAgent
from .tools.sql_binding import supported_sql_site


class RemediationAgent:
    name = "Remediation"
    responsibility = "Generate guidance or propose a scoped, reviewable edit."

    def run(self, findings, sources, originals, secret_files, provider, redact, limits, deadline, policy):
        proposals, provider_tools, verification_tools = [], [], []
        verified_attempts = retries = 0
        verification_ms = 0.0
        by_path = {}
        for item in findings:
            by_path.setdefault(item.file_path, []).append(item)
        for item in findings:
            proposal = PatchResult(
                finding_id=item.id, target_file=item.file_path, remediation_explanation=item.remediation,
            )
            source = sources.get(item.file_path)
            if source and item.file_path not in secret_files and verified_attempts < 4 and item.policy_blocking:
                lines = source.split("\n")
                line = lines[item.line_number - 1] if item.line_number <= len(lines) else ""
                if item.rule_id == "B501" and re.search(r"\bverify\s*=\s*False\b", line):
                    replacement = re.sub(r"(\bverify\s*=\s*)False\b", r"\g<1>True", line, count=1)
                    started = time.perf_counter()
                    proposal, tools = VerificationAgent().run(
                        Edit(item.file_path, item.line_number, item.line_number, line, replacement),
                        item, source, by_path[item.file_path], redact, limits, deadline, policy.blocks,
                        original_source=originals[item.file_path],
                    )
                    verification_ms += (time.perf_counter() - started) * 1000
                    proposal.expected_improvement = "Enable TLS certificate verification."
                    proposal.compatibility = "The endpoint must present a certificate trusted by the client."
                    verified_attempts += 1
                    verification_tools.extend(tools)
                elif item.rule_id == "B608" and not supported_sql_site(source, item):
                    proposal.remediation_explanation += (
                        " Identify the driver and confirm the query shape before choosing a binding style."
                    )
                elif (provider.enabled and line and item.category == "security"
                      and item.rule_id in {"B307", "B608"}):
                    feedback = []
                    history = []
                    attempts = min(limits.patch_retries + 1, 4 - verified_attempts)
                    for attempt in range(attempts):
                        advice, tool = provider.ask(PatchAdvice, PATCH_PROMPT, {
                            "finding_id": item.id, "target_file": item.file_path, "rule": item.rule_id,
                            "line": item.line_number, "context": context(source, item.line_number),
                            "verification_feedback": feedback,
                            **({"parameter_style": "SQLite qmark with ordered tuple"} if item.rule_id == "B608" else {}),
                        }, redact)
                        provider_tools.append(tool)
                        retries += int(attempt > 0 and tool.provider_attempted)
                        if not advice:
                            break
                        started = time.perf_counter()
                        proposal, tools = VerificationAgent().run(
                            Edit(item.file_path, item.line_number, item.line_number, line, advice.replacement),
                            item, source, by_path[item.file_path], redact, limits, deadline, policy.blocks,
                            original_source=originals[item.file_path],
                        )
                        verification_ms += (time.perf_counter() - started) * 1000
                        verified_attempts += 1
                        verification_tools.extend(tools)
                        proposal.mode = "AI"
                        proposal.remediation_explanation = redact(advice.explanation)
                        proposal.expected_improvement = item.remediation
                        proposal.assumptions = redact(advice.assumptions)
                        proposal.compatibility = redact(advice.compatibility)
                        feedback = proposal.checks
                        history.append([proposal.status, *proposal.checks])
                        proposal.attempts = history
                        if proposal.status in {"static verified", "incomplete"}:
                            break
            item.verification = proposal.status if proposal.status != "guidance" else "not proposed"
            proposals.append(proposal)
        return proposals, provider_tools, verification_tools, verified_attempts, retries, verification_ms


def context(source, line):
    lines = source.splitlines()
    left, right = max(line - 4, 0), min(line + 3, len(lines))
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return {"nearby": "\n".join(lines[left:right])[:2500], "start_line": left + 1}
    imports = [lines[node.lineno - 1] for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    owners = [node for node in ast.walk(tree)
              if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
              and node.lineno <= line <= node.end_lineno]
    owner = min(owners, key=lambda node: node.end_lineno - node.lineno) if owners else None
    return {
        "nearby": "\n".join(lines[left:right])[:2500], "start_line": left + 1,
        "enclosing_declaration": lines[owner.lineno - 1][:300] if owner else "",
        "imports": "\n".join(imports)[:600],
    }
