"""Policy evaluates deterministic findings and mandatory coverage."""
from dataclasses import dataclass

from .state import SEVERITY_ORDER, Gate, Severity


@dataclass(frozen=True)
class Policy:
    security: Severity = Severity.HIGH
    quality: Severity | None = Severity.HIGH
    dependency_required: bool = False

    def blocks(self, finding):
        threshold = self.quality if finding.category == "quality" else self.security
        return threshold is not None and SEVERITY_ORDER.index(finding.severity) <= SEVERITY_ORDER.index(threshold)

    def evaluate(self, findings, coverage, scanned, input_error=False):
        for finding in findings:
            finding.policy_blocking = self.blocks(finding)
        if input_error:
            return Gate.ERROR, "Input could not be audited."
        incomplete = not coverage.complete_for(scanned)
        if any(item.policy_blocking for item in findings):
            message = "Open findings violate the configured policy."
            if incomplete:
                message += " Mandatory coverage is also incomplete."
            return Gate.FAIL, message
        if incomplete:
            return Gate.INCOMPLETE, "Mandatory coverage is incomplete."
        return Gate.PASS, "Mandatory scanners completed and no findings exceeded policy thresholds."
