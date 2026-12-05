import re
from enum import Enum
from html import escape
from typing import Any, Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER = tuple(Severity)
SOURCE_SCANNERS = {"Python AST", "bandit", "ruff", "Credential patterns"}


class Gate(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCOMPLETE = "INCOMPLETE"
    ERROR = "ERROR"


class Status(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    INCOMPLETE = "incomplete"
    SKIPPED = "skipped"


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


def markdown_text(text):
    return re.sub(r"([\\\x60\[\]!*_#|])", r"\\\1", escape(text, quote=False)).replace("\n", " ")


class ScannerEvidence(Model):
    scanner: str
    rule: str
    severity: Severity
    confidence: str


class Finding(Model):
    id: str
    file_path: str
    line_number: int = Field(ge=1)
    end_line: int | None = Field(default=None, ge=1)
    column: int = Field(default=1, ge=1)
    severity: Severity
    confidence: Literal["HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    ai_severity: Severity | None = None
    ai_explanation: str | None = None
    potential_false_positive: bool = False
    title: str
    description: str
    cwe_id: str | None = None
    snippet: str
    source: Literal["static", "agent"] = "static"
    scanners: list[str] = Field(default_factory=list)
    scanner_evidence: list[ScannerEvidence] = Field(default_factory=list)
    rule_id: str | None = None
    contributing_rules: list[str] = Field(default_factory=list)
    category: Literal["security", "quality", "secret", "dependency"] = "security"
    remediation: str = "Review the reported operation and its inputs."
    lifecycle: Literal["open"] = "open"
    policy_blocking: bool = False
    verification: str = "not proposed"
    attribution: Literal["full audit", "changed line", "outside changed lines", "unknown"] = "full audit"
    baseline: Literal["not reviewed", "matched on unchanged line", "rule absent in base file",
                      "no base file", "unconfirmed"] = "not reviewed"


class PatchResult(Model):
    finding_id: str
    target_file: str = ""
    mode: Literal["guidance", "deterministic", "AI"] = "guidance"
    status: Literal["guidance", "invalid", "rejected", "incomplete", "static verified"] = "guidance"
    diff: str = ""
    patch_bytes_b64: str = ""
    applicability: Literal["not checked", "applicable", "not applicable"] = "not checked"
    remediation_explanation: str
    expected_improvement: str = ""
    assumptions: str = ""
    compatibility: str = ""
    regression_test_code: str = ""
    is_valid_syntax: bool = False
    behaviour: Literal["not performed"] = "not performed"
    checks: list[str] = Field(default_factory=list)
    introduced_rules: list[str] = Field(default_factory=list)
    attempts: list[list[str]] = Field(default_factory=list)


class ToolRecord(Model):
    name: str
    status: Status
    duration_ms: float = 0
    scanned: int = 0
    detail: str = ""
    provider_kind: Literal["mock", "live Gemini"] | None = None
    provider_outcome: Literal["skipped", "request failed", "response rejected", "response accepted"] | None = None
    provider_attempted: bool = False


class Trace(Model):
    agent: str
    responsibility: str
    status: Status
    duration_ms: float = 0
    dependencies: list[str] = Field(default_factory=list)
    tools: list[ToolRecord] = Field(default_factory=list)
    findings: int = 0
    mode: Literal["local", "AI-assisted"] = "local"
    provider_requests: int = 0
    advisory_outcomes: list[str] = Field(default_factory=list)
    retries: int = 0
    detail: str = ""


class SkippedFile(Model):
    path: str
    reason: str
    affects_coverage: bool = False


class Coverage(Model):
    discovered: int = 0
    eligible: int = 0
    bytes_analyzed: int = 0
    lines_analyzed: int = 0
    skipped: list[SkippedFile] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    mandatory: list[ToolRecord] = Field(default_factory=list)

    def complete_for(self, scanned: int) -> bool:
        return (
            scanned > 0 and scanned == self.eligible and not self.limitations
            and not any(item.affects_coverage for item in self.skipped)
            and SOURCE_SCANNERS.issubset({tool.name for tool in self.mandatory if tool.scanned == self.eligible})
            and all(tool.status == Status.SUCCESS for tool in self.mandatory)
        )


class AuditReport(Model):
    scanned_files: list[str]
    total_findings: int
    findings: list[Finding]
    patches: list[PatchResult]
    # Compatibility input for legacy report consumers. Policy status is authoritative.
    quality_gate_passed: bool = False
    status: Gate | None = None
    summary: str
    scope: str = "Python source"
    coverage: Coverage = Field(default_factory=Coverage)
    trace: list[Trace] = Field(default_factory=list)
    security_threshold: Severity = Severity.HIGH
    quality_threshold: Severity | None = Severity.HIGH
    dependency_required: bool = False
    duration_ms: float = 0
    provider_requests: int = 0
    dependency_details: list[str] = Field(default_factory=list)
    review_details: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def set_legacy_gate(self):
        if self.status is not None:
            self.quality_gate_passed = self.status == Gate.PASS
        return self

    @computed_field
    @property
    def coverage_complete(self) -> bool:
        return self.coverage.complete_for(len(self.scanned_files))

    @computed_field
    @property
    def blocking_findings(self) -> int:
        return sum(item.policy_blocking for item in self.findings)

    @property
    def gate(self) -> Gate:
        if self.status is not None:
            return self.status
        return Gate.PASS if self.quality_gate_passed else Gate.FAIL

    def to_sarif(self) -> dict[str, Any]:
        rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        levels = dict(zip(Severity, ("error", "error", "warning", "note", "note")))
        for finding in self.findings:
            rule = finding.rule_id or finding.cwe_id or finding.id
            rules.setdefault(rule, {
                "id": rule, "name": finding.title, "shortDescription": {"text": finding.title},
            })
            results.append({
                "ruleId": rule, "level": levels[finding.severity],
                "message": {"text": finding.description},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(finding.file_path.replace("\\", "/"), safe="/")},
                    "region": {
                        "startLine": finding.line_number,
                        "endLine": finding.end_line or finding.line_number,
                        "startColumn": finding.column,
                        "snippet": {"text": finding.snippet},
                    },
                }}],
                "fingerprints": {"findingId": finding.id},
                "properties": {
                    "policyBlocking": finding.policy_blocking, "attribution": finding.attribution,
                    "baseline": finding.baseline,
                    "scanners": finding.scanners, "confidence": finding.confidence,
                    "scannerEvidence": [item.model_dump(mode="json") for item in finding.scanner_evidence],
                    "cwe": finding.cwe_id or "", "remediation": finding.remediation,
                    "lifecycle": finding.lifecycle, "verification": finding.verification,
                    "aiSeverity": finding.ai_severity.value if finding.ai_severity else "",
                },
            })
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "CodeSentinel", "rules": list(rules.values())}},
                "invocations": [{
                    "executionSuccessful": self.gate in (Gate.PASS, Gate.FAIL) and self.coverage_complete,
                    "properties": {"auditStatus": self.gate.value},
                }],
                "properties": {
                    "auditStatus": self.gate.value, "summary": self.summary, "scope": self.scope,
                    "blockingFindings": self.blocking_findings,
                    "coverage": self.coverage.model_dump(mode="json"),
                    "trace": [item.model_dump(mode="json") for item in self.trace],
                    "dependencyRisks": self.dependency_details,
                    "gitReview": self.review_details,
                    "patchVerification": [
                        {"findingId": patch.finding_id, "mode": patch.mode, "status": patch.status,
                         "behaviour": patch.behaviour, "applicability": patch.applicability,
                         "attempts": patch.attempts, "introducedRules": patch.introduced_rules}
                        for patch in self.patches if patch.mode != "guidance"
                    ],
                    "securityThreshold": self.security_threshold.value,
                    "qualityThreshold": self.quality_threshold.value if self.quality_threshold else "OFF",
                },
                "results": results,
            }],
        }

    def to_markdown(self) -> str:
        lines = [
            "# CodeSentinel audit", "", f"**Policy gate:** {self.gate.value}", "", self.summary, "",
            f"Scope: {self.scope}. Discovered {self.coverage.discovered}, eligible "
            f"{self.coverage.eligible}, scanned {len(self.scanned_files)}, "
            f"skipped {len(self.coverage.skipped)}. Blocking findings: {self.blocking_findings}.",
            f"Thresholds: security {self.security_threshold.value}, quality "
            f"{self.quality_threshold.value if self.quality_threshold else 'advisory'}. "
            f"Dependency lookup required: {self.dependency_required}.", "", "## Coverage",
        ]
        lines.extend(f"- {tool.name}: {tool.status.value}. {tool.detail}" for tool in self.coverage.mandatory)
        lines.extend(f"- {detail}" for detail in self.coverage.limitations)
        lines.extend(f"- {markdown_text(item.path)}: {item.reason}" for item in self.coverage.skipped)
        lines.extend(["", "## Findings"])
        if not self.findings:
            lines.append("No findings collected within the available coverage.")
        for finding in self.findings:
            lines.extend([
                "", f"### {finding.severity.value} · {markdown_text(finding.title)}",
                f"- {markdown_text(finding.file_path)}:{finding.line_number} · {finding.rule_id or finding.id} "
                f"· {', '.join(finding.scanners)} · {finding.attribution}",
                f"- {markdown_text(finding.description)}",
                f"- {finding.remediation}",
                f"- Confidence: {finding.confidence}. Policy blocking: {finding.policy_blocking}. "
                f"Verification: {finding.verification}.",
                f"- Evidence: {markdown_text(finding.snippet)}",
            ])
            if finding.baseline != "not reviewed":
                lines.append(f"- Baseline: {finding.baseline}.")
            if finding.ai_severity:
                lines.append(f"- AI advisory ({finding.ai_severity.value}): {markdown_text(finding.ai_explanation or '')}")
        if self.review_details:
            lines.extend(["", "## Git review", *self.review_details])
        lines.extend(["", "## Dependency review", *map(markdown_text, self.dependency_details), "", "## Remediation"])
        for patch in self.patches:
            lines.extend([
                "", f"### {markdown_text(patch.target_file)} · {patch.status} ({patch.mode})",
                markdown_text(patch.remediation_explanation), f"Behavioural verification: {patch.behaviour}.",
                f"Patch applicability: {patch.applicability}.",
                *(f"- {check}" for check in patch.checks),
            ])
            if patch.diff:
                lines.extend(["````diff", patch.diff.rstrip(), "````"])
        lines.extend(["", "## Agent execution"])
        for stage in self.trace:
            lines.append(f"- {stage.agent}: {stage.status.value} ({stage.duration_ms:.1f} ms). {stage.detail}")
            if stage.advisory_outcomes:
                lines.append(f"  - {stage.mode}. {stage.provider_requests} requests. " + ", ".join(stage.advisory_outcomes))
            lines.extend(f"  - {tool.name}: {tool.status.value} ({tool.duration_ms:.1f} ms). {tool.detail}"
                         for tool in stage.tools)
        return "\n".join(lines) + "\n"
