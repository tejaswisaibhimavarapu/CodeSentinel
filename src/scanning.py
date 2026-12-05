"""Independent deterministic scanners sharing an immutable source snapshot."""
import hashlib
import json
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory

from .privacy import detect
from .scope import Limits
from .state import SEVERITY_ORDER, Finding, ScannerEvidence, Severity, Status, ToolRecord
from .tools.ast_parser import parse_python

RUFF_SELECT = "F,C901,E722,B,BLE,PLE,PLW"
QUALITY_HIGH = {"F821", "F822", "F823", "E999", "invalid-syntax"}
MAX_FINDINGS = 4_000
AST_RULES = {
    "dangerous call: eval": ("B307", "CWE-95", "Parse literal data with ast.literal_eval or a format-specific parser."),
    "dangerous call: exec": ("B102", "CWE-95", "Replace dynamically executed code with explicit dispatch."),
    "dangerous call: system": ("B605", "CWE-78", "Use a fixed executable and a list of arguments with shell disabled."),
    "formatted SQL execution": ("B608", "CWE-89", "Pass values separately using the driver's query parameters."),
}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    tools: list[ToolRecord] = field(default_factory=list)
    completed: set[str] = field(default_factory=set)

    @property
    def status(self) -> Status:
        if not self.tools:
            return Status.SKIPPED
        if all(tool.status == Status.SUCCESS for tool in self.tools):
            return Status.SUCCESS
        if all(tool.status == Status.FAILED for tool in self.tools):
            return Status.FAILED
        return Status.INCOMPLETE


def finding(path, line, rule, title, description, severity, scanner, redact, **details):
    column = details.get("column", 1)
    key = f"{scanner}\0{rule}\0{path}\0{line}\0{column}"
    return Finding(
        id=hashlib.sha256(key.encode("utf-8")).hexdigest()[:24],
        file_path=path, line_number=line, rule_id=rule, contributing_rules=[rule],
        title=redact(title), description=redact(description), severity=severity,
        scanners=[scanner], scanner_evidence=[
            ScannerEvidence(scanner=scanner, rule=rule, severity=severity,
                            confidence=details.get("confidence", "UNKNOWN")),
        ], **details,
    )


def subprocess_json(module, args, cwd, limits, deadline):
    start = time.monotonic()
    timeout = min(limits.scanner_seconds, deadline - start)
    error = ""
    payload = None
    if timeout <= 0:
        error = "Audit time budget exhausted."
    else:
        try:
            result = subprocess.run(
                [sys.executable, "-I", "-m", module, *args], cwd=cwd,
                capture_output=True, timeout=timeout, check=False,
            )
            if f"No module named {module}".encode() in result.stderr and not result.stdout:
                error = "Scanner module is not installed."
            elif module == "pip_audit" and not result.stdout and any(token in result.stderr for token in (
                b"ConnectionError", b"SSLError", b"HTTPSConnectionPool", b"Access is denied", b"timed out",
            )):
                error = "Advisory service or local advisory cache could not be reached."
            elif result.returncode not in (0, 1):
                error = "Tool unavailable or exited with an execution error."
            elif len(result.stdout) > limits.total_bytes * 8:
                error = "Tool output exceeds the result size limit."
            else:
                payload = json.loads(result.stdout)
        except subprocess.TimeoutExpired:
            error = "Scanner timed out."
        except (ValueError, UnicodeError, RecursionError):
            error = "Tool returned malformed JSON."
        except OSError:
            error = "Scanner could not start."
    return payload, ToolRecord(
        name=module, duration_ms=(time.monotonic() - start) * 1000,
        status=Status.FAILED if error else Status.SUCCESS, detail=error,
    )


class SecurityAgent:
    name = "Security analysis"
    responsibility = "Analyze Python AST and run Bandit on the scoped source snapshot."

    def run(self, files, redact, limits, deadline):
        start = time.monotonic()
        result = ScanResult()
        for name, source in files.items():
            if time.monotonic() >= deadline or len(result.findings) >= MAX_FINDINGS:
                break
            try:
                analysis = parse_python(source)
                compile(source, "<audit source>", "exec", dont_inherit=True)
            except SyntaxError as error:
                result.findings.append(finding(
                    name, max(error.lineno or 1, 1), "PY-SYNTAX", "Python syntax error",
                    "Python compilation rejected the source.", Severity.HIGH, "AST", redact,
                    confidence="HIGH", snippet="Source omitted for parser errors.",
                    category="quality", remediation="Correct the syntax and run the audit again.",
                ))
                continue
            except (ValueError, RecursionError, OverflowError):
                continue
            remaining = MAX_FINDINGS - len(result.findings)
            if len(analysis.dangerous_usages) <= remaining:
                result.completed.add(name)
            for use in analysis.dangerous_usages[:remaining]:
                rule, cwe, fix = AST_RULES[use.kind]
                result.findings.append(finding(
                    name, use.line_number, rule, use.kind, "Review how the input reaches this operation.",
                    Severity.HIGH, "AST", redact, cwe_id=cwe, remediation=fix,
                    confidence="MEDIUM", snippet=redact(use.snippet),
                    end_line=use.end_line, column=use.column,
                ))
        count = len(result.completed)
        ast_record = ToolRecord(
            name="Python AST", status=Status.SUCCESS if count == len(files) else Status.INCOMPLETE,
            scanned=count, duration_ms=(time.monotonic() - start) * 1000,
            detail="" if count == len(files) else "Parser or diagnostic budget prevented complete AST coverage.",
        )
        bandit = external_scan("bandit", files, redact, limits, deadline)
        result.tools = [ast_record, *bandit.tools]
        result.completed &= bandit.completed
        result.findings.extend(bandit.findings)
        return result


class QualityAgent:
    name = "Code quality"
    responsibility = "Review correctness, maintainability, complexity and exception handling."

    def run(self, files, redact, limits, deadline):
        return external_scan("ruff", files, redact, limits, deadline)


class SecretAgent:
    name = "Secret detection"
    responsibility = "Identify supported credential patterns and emit redacted evidence."

    def run(self, files, redact, limits, deadline):
        start = time.monotonic()
        result = ScanResult()
        for name, source in files.items():
            if time.monotonic() >= deadline or len(result.findings) >= MAX_FINDINGS:
                break
            matches = detect(source)
            remaining = MAX_FINDINGS - len(result.findings)
            for item in matches[:remaining]:
                result.findings.append(finding(
                    name, item.line, "CS-SECRET", item.title, "Credential-like material appears in source.",
                    Severity.HIGH, "Secrets", redact, column=item.column, confidence="MEDIUM",
                    category="secret", cwe_id="CWE-798", snippet="[REDACTED]",
                    remediation="Rotate the credential and move its replacement to secure configuration.",
                ))
            if len(matches) <= remaining:
                result.completed.add(name)
        complete = len(result.completed) == len(files)
        result.tools.append(ToolRecord(
            name="Credential patterns", status=Status.SUCCESS if complete else Status.INCOMPLETE,
            scanned=len(result.completed), duration_ms=(time.monotonic() - start) * 1000,
            detail="" if complete else "Time or diagnostic budget prevented complete credential scanning.",
        ))
        return result


def external_scan(module, files, redact, limits: Limits, deadline):
    if not files:
        return ScanResult()
    outcomes = ScanResult()
    args = {
        "bandit": ["--ignore-nosec", "-q", "-f", "json"],
        "ruff": ["check", "--isolated", "--no-cache", "--ignore-noqa", "--output-format", "json",
                 "--target-version", "py312", "--select", RUFF_SELECT, "--config", "lint.mccabe.max-complexity=10"],
    }[module]
    try:
        with TemporaryDirectory(prefix="codesentinel-scan-") as directory:
            root = Path(directory)
            # Flat, fixed names avoid interacting with target paths or scanner config.
            names = {f"source_{index:04}.py": name for index, name in enumerate(files)}
            for alias, name in names.items():
                (root / alias).write_text(files[name], encoding="utf-8", newline="\n")
            payload, tool = subprocess_json(module, [*args, *names], root, limits, deadline)
            if tool.status == Status.SUCCESS:
                try:
                    if module == "bandit":
                        outcomes.completed, outcomes.findings = bandit_rows(payload, names, redact)
                    else:
                        outcomes.findings = ruff_rows(payload, names, redact)
                        outcomes.completed = set(files)
                except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                    tool.status = Status.FAILED
                    tool.detail = "Scanner output did not match the required response schema."
                else:
                    if len(outcomes.completed) != len(files):
                        tool.status = Status.INCOMPLETE
                        tool.detail = "Scanner reported errors or omitted source files."
            tool.scanned = len(outcomes.completed)
            outcomes.tools.append(tool)
    except OSError:
        outcomes.tools.append(ToolRecord(name=module, status=Status.FAILED, detail="Could not create scanner snapshot."))
    return outcomes


def bandit_rows(payload, names, redact):
    if not isinstance(payload["errors"], list) or not isinstance(payload["results"], list):
        raise ValueError
    metrics = payload["metrics"]
    known = {Path(path).name: name for path, name in names.items()}
    completed = {known[Path(path).name] for path in metrics if path != "_totals"}
    for row in payload["errors"]:
        completed.discard(known[Path(row["filename"]).name])
    rows = []
    for item in payload["results"]:
        path = known[Path(item["filename"]).name]
        rule = item["test_id"]
        reference = item.get("issue_cwe", {}).get("id")
        category = "secret" if rule in {"B105", "B106", "B107"} else "security"
        rows.append(finding(
            path, item["line_number"], rule, item["test_name"],
            "Bandit identified a possible hardcoded credential." if category == "secret" else item["issue_text"],
            Severity(item["issue_severity"]), "Bandit", redact,
            confidence=item["issue_confidence"], cwe_id=f"CWE-{reference}" if reference else None,
            category=category, column=item.get("col_offset", 0) + 1,
            end_line=item.get("end_line") or item["line_number"],
            snippet="[REDACTED]" if category == "secret" else redact(item["code"]),
            remediation=("Rotate any exposed credential and use secure configuration." if category == "secret"
                         else "Review the flagged operation and follow the Bandit rule guidance."),
        ))
    if len(rows) > 12000:
        raise ValueError
    return completed, rows


def ruff_rows(payload, names, redact):
    if not isinstance(payload, list) or len(payload) > 12000:
        raise ValueError
    rows = []
    for item in payload:
        name = names[Path(item["filename"]).name]
        rule = item["code"]
        location = item["location"]
        if rule in {"invalid-syntax", "E999"}:
            continue  # AST provides a separate parser diagnostic and incomplete coverage.
        rows.append(finding(
            name, location["row"], rule, f"Ruff {rule}", item["message"],
            Severity.HIGH if rule in QUALITY_HIGH else Severity.LOW,
            "Ruff", redact, confidence="HIGH", category="quality", column=location["column"],
            end_line=item["end_location"]["row"], snippet="See the reported location.",
            remediation="Apply Ruff rule guidance and check the surrounding behaviour.",
        ))
    return rows


def correlate(findings):
    groups = {}
    for item in findings:
        rule = "credential-assignment" if item.rule_id in {"CS-SECRET", "B105", "B106", "B107"} else item.rule_id
        groups.setdefault((item.file_path, item.line_number, rule), []).append(item)
    result = []
    for items in groups.values():
        scanners = sorted(item.scanners[0] if item.scanners else item.source for item in items)
        if scanners in (["AST", "Bandit"], ["Bandit", "Secrets"]):
            primary = next(item for item in items if item.scanners != ["Bandit"])
            supporting = next(item for item in items if item.scanners == ["Bandit"])
            tolerance = 2 if primary.category == "secret" else 0
            if abs(primary.column - supporting.column) <= tolerance or primary.rule_id == "B608":
                primary.scanners.append("Bandit")
                primary.scanner_evidence.extend(supporting.scanner_evidence)
                primary.contributing_rules = sorted(set(primary.contributing_rules + supporting.contributing_rules))
                primary.severity = min((primary.severity, supporting.severity), key=SEVERITY_ORDER.index)
                result.append(primary)
                continue
        result.extend({item.id: item for item in items}.values())
    return sorted(result, key=lambda item: (
        SEVERITY_ORDER.index(item.severity), item.file_path, item.line_number, item.column, item.rule_id or "",
    ))
