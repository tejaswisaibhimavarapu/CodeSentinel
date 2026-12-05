"""Execute the fixed, keyless CodeSentinel fixture evaluation."""
import io
import json
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from src.cli import render
from src.orchestrator import AuditOrchestrator
from src.policy import Policy
from src.privacy import Redactor
from src.scanning import QualityAgent, ScanResult, external_scan
from src.scope import Limits
from src.state import Finding, Severity, Status, ToolRecord
from src.tools.patch_verifier import Edit, VerificationAgent

ROOT = Path(__file__).resolve().parents[1]
TLS = (ROOT / "examples" / "vulnerable" / "transport.py").read_text(encoding="utf-8")


@dataclass(frozen=True)
class Case:
    path: str
    source: str
    expected: tuple[tuple[int, str], ...] = ()


CASES = (
    Case("legacy/eval.py", "def read(text):\n    return eval(text)\n", ((2, "B307"),)),
    Case("nested/eval.py", "def read(text):\n    return eval(text)\n", ((2, "B307"),)),
    Case("alias.py", "from builtins import eval as parse\nVALUE = parse('1')\n", ((2, "B307"),)),
    Case("tls.py", TLS, ((6, "B501"),)),
    Case("query.py", (ROOT / "examples" / "vulnerable" / "query.py").read_text(encoding="utf8"), ((5, "B608"),)),
    Case("credential.py", "APP_TOKEN = 'synthetic-security-eval-h93h'\n", ((1, "CS-SECRET"),)),
    Case("quality.py", "import math\nANSWER = 42\n", ((1, "F401"),)),
    Case("clean_tls.py", TLS.replace("verify=False", "verify=True")),
    Case("clean_query.py", (ROOT / "examples" / "clean" / "query.py").read_text(encoding="utf8")),
    Case("clean_parser.py", "import json as parser\nVALUE = parser.loads('1')\n"),
    Case("shadowed.py", "def eval(value):\n    return value\n\nVALUE = eval(1)\n"),
    Case("other_execute.py", "def emit(target, value):\n    return target.execute(f'message {value}')\n"),
    Case("configured.py", "import os\nAPI_TOKEN = os.getenv('APP_TOKEN')\n"),
    Case("okay.py", "ANSWER = 42\n"),
)


def as_zip(cases):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as repo:
        for case in cases:
            repo.writestr(case.path, case.source)
    return output.getvalue()


def performance(report):
    return {
        "files": len(report.scanned_files), "bytes": report.coverage.bytes_analyzed,
        "lines": report.coverage.lines_analyzed, "duration_ms": report.duration_ms,
        "scanner_ms": {tool.name: round(tool.duration_ms, 2) for tool in report.coverage.mandatory},
        "agent_ms": {item.agent: item.duration_ms for item in report.trace},
        "provider_requests": report.provider_requests,
    }


def diff_evaluation():
    if not shutil.which("git"):
        return {"status": "skipped", "reason": "Git unavailable."}
    with tempfile.TemporaryDirectory(prefix="codesentinel-eval-") as directory:
        def git(*args):
            subprocess.run(["git", "-C", directory, *args], capture_output=True, check=True, timeout=10)

        git("init")
        git("config", "user.name", "CodeSentinel fixture")
        git("config", "user.email", "fixture@example.invalid")
        source = Path(directory) / "review.py"
        source.write_bytes(b"old = eval('1')\nnew = 2\n")
        git("add", "--", "review.py")
        git("commit", "-m", "Controlled baseline")
        source.write_bytes(b"old = eval('1')\nnew = eval('2')\n")
        report = AuditOrchestrator().run(directory, diff=True, base_ref="HEAD")
    actual = {str(item.line_number): [item.attribution, item.baseline]
              for item in report.findings if item.rule_id == "B307"}
    expected = {"1": ["outside changed lines", "matched on unchanged line"],
                "2": ["changed line", "unconfirmed"]}
    return {"status": report.gate.value, "actual": actual, "expected": expected}


def security_evaluation():
    engine = AuditOrchestrator()
    report = engine.run_upload("controlled.zip", as_zip(CASES))
    expected = {(case.path, line, rule) for case in CASES for line, rule in case.expected}
    actual = {(item.file_path, item.line_number, item.rule_id) for item in report.findings}
    true, false_p, false_n = len(expected & actual), len(actual - expected), len(expected - actual)
    precision = true / (true + false_p) if true + false_p else 0.0
    recall = true / (true + false_n) if true + false_n else 0.0
    negatives = {case.path for case in CASES if not case.expected}
    negative_hits = negatives & {path for path, _, _ in actual}
    medium = tuple(Case(f"pkg_{index:02}/{case.path}", case.source) for index in range(4) for case in CASES)
    perf = engine.run_upload("medium.zip", as_zip(medium))

    def unavailable(module, *args):
        if module == "bandit":
            return ScanResult(tools=[ToolRecord(name="bandit", status=Status.FAILED, detail="Mock unavailable scanner.")])
        return external_scan(module, *args)

    with patch("src.scanning.external_scan", side_effect=unavailable):
        clean_incomplete = AuditOrchestrator().run_upload("clean.py", b"VALUE = 1\n")
    scenarios = {
        "mixed_vulnerable": (report.gate.value, "FAIL"),
        "clean": (engine.run(str(ROOT / "examples" / "clean")).gate.value, "PASS"),
        "invalid_zip": (engine.run_upload("invalid.zip", b"invalid").gate.value, "ERROR"),
        "empty": (engine.run_upload("empty.py", b"").gate.value, "INCOMPLETE"),
        "mandatory_scanner_unavailable_mock": (clean_incomplete.gate.value, "INCOMPLETE"),
    }
    redaction = all("synthetic-security-eval-h93h" not in render(report, fmt) for fmt in
                    ("markdown", "json", "sarif"))
    return {
        "fixture_files": len(CASES), "labeled_findings": len(expected), "true_positives": true,
        "false_positives": false_p, "false_negatives": false_n,
        "precision": precision, "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "negative_files": len(negatives), "negative_files_flagged": len(negative_hits),
        "negative_file_false_positive_rate": len(negative_hits) / len(negatives),
        "category_coverage": {rule: f"{sum(item[2] == rule for item in expected & actual)}/"
                                    f"{sum(item[2] == rule for item in expected)}"
                              for rule in sorted({item[2] for item in expected})},
        "unmatched_findings": sorted(actual - expected), "missed_findings": sorted(expected - actual),
        "coverage_complete": report.coverage_complete,
        "gates": {name: {"actual": got, "expected": want} for name, (got, want) in scenarios.items()},
        "redaction": redaction, "small": performance(report), "medium": performance(perf),
        "git_review": diff_evaluation(),
    }


def patch_evaluation():
    baseline = AuditOrchestrator().run_upload("tls.py", TLS.encode("utf-8"))
    target = next(item for item in baseline.findings if item.rule_id == "B501")
    line = target.line_number
    original = TLS.splitlines()[line - 1]
    fixed = original.replace("verify=False", "verify=True")

    def verify(path="tls.py", number=line, expected=original, replacement=fixed):
        edit = Edit(path, number, number, expected, replacement)
        result, _ = VerificationAgent().run(
            edit, target, TLS, baseline.findings, Redactor(), Limits(), time.monotonic() + 15, Policy().blocks,
        )
        return {"status": result.status, "syntax": result.is_valid_syntax, "behaviour": result.behaviour,
                "checks": result.checks, "introduced_rules": result.introduced_rules}

    actual = {
        "targeted": verify(), "empty": verify(replacement=""),
        "removed_behaviour": verify(replacement="    pass"),
        "file_or_function_deletion": verify(replacement="\n"),
        "invalid_syntax": verify(replacement="    return ("),
        "malformed_diff": verify(replacement="@@broken"),
        "unauthorized_path": verify(path="../other.py"),
        "unrelated_change": verify(replacement=fixed.replace("timeout=10", "timeout=0")),
        "stale_context": verify(expected=original + "# stale"),
        "unresolved": verify(replacement=original + " # still unsafe"),
    }
    with patch.object(QualityAgent, "run", return_value=ScanResult(
        tools=[ToolRecord(name="ruff", status=Status.FAILED, detail="Mock unavailable scanner.")]
    )):
        actual["scanner_unavailable_mock"] = verify()
    real = QualityAgent.run

    def introduced(self, files, redact, limits, deadline):
        result = real(self, files, redact, limits, deadline)
        result.findings.append(Finding(
            id="mock", file_path="tls.py", line_number=line, title="Mock newly introduced correctness issue",
            description="Controlled verifier response", snippet="", severity=Severity.HIGH,
            category="quality", rule_id="F821", scanners=["Ruff"],
        ))
        return result

    with patch.object(QualityAgent, "run", introduced):
        actual["introduced_blocking_mock"] = verify()
    expected = {key: "rejected" for key in actual}
    expected.update(targeted="static verified", invalid_syntax="invalid", scanner_unavailable_mock="incomplete")
    for name, result in actual.items():
        result["expected"] = expected[name]
    return {"cases": actual, "original_gate": baseline.gate.value,
            "status_matches": sum(item["status"] == item["expected"] for item in actual.values())}


def main():
    from scripts.expanded_evaluation import expanded_evaluation

    try:
        security = security_evaluation()
        patches = patch_evaluation()
        expanded = expanded_evaluation()
        passed = evaluation_passed(security, patches, expanded)
    except Exception as exc:
        print(f"Evaluation failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    print(json.dumps({"security": security, "patches": patches, "expanded": expanded}, indent=2))
    return 0 if passed else 1


def evaluation_passed(security, patches, expanded):
    review = security["git_review"]
    return (
        security["redaction"] and security["coverage_complete"] and security["false_negatives"] == 0
        and all(row["actual"] == row["expected"] for row in security["gates"].values())
        and patches["status_matches"] == len(patches["cases"])
        and patches["original_gate"] == "FAIL"
        and patches["cases"]["introduced_blocking_mock"]["introduced_rules"] == ["F821"]
        and (review["status"] == "skipped" or (review["status"] == "FAIL" and review["actual"] == review["expected"]))
        and expanded["coverage_complete"] and not expanded["missing_mandatory"]
        and all(row["actual"] == row["expected"] for row in expanded["gates"].values())
    )


if __name__ == "__main__":
    raise SystemExit(main())
