"""Coordinate specialist stages and assemble a deterministic audit report."""
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath

from .advisory import Provider, TriageAgent
from .dependencies import DependencyAgent
from .policy import Policy
from .privacy import Redactor
from .remediation import RemediationAgent
from .scanning import QualityAgent, ScanResult, SecretAgent, SecurityAgent, correlate
from .scope import InputError, Limits, Scope, from_upload, is_manifest, local_scope
from .state import AuditReport, Gate, Status, ToolRecord, Trace
from .tools.patch_verifier import VerificationAgent

# Retained as a convenience for legacy callers. Live provider validation accepts strict JSON only.
def extract_json_object(text):
    candidate = re.sub(r"\x60\x60\x60(?:json)?\s*", "", text, flags=re.IGNORECASE)
    decoder = json.JSONDecoder()
    for index, character in enumerate(candidate):
        if character == "{":
            try:
                payload, _ = decoder.raw_decode(candidate[index:])
                return payload
            except (json.JSONDecodeError, RecursionError):
                continue
    return None


class AuditOrchestrator:
    def __init__(self, *, limits=None, policy=None, ai=False, llm=None, dependency_lookup=False):
        self.limits = limits or Limits()
        self.policy = policy or Policy()
        self.ai = ai
        self.llm = llm
        self.dependency_lookup = dependency_lookup or self.policy.dependency_required

    def run(self, target, diff=False, base_ref="HEAD~1"):
        return self._audit(lambda deadline: local_scope(
            target, self.limits, deadline, diff=diff, base=base_ref,
        ), "Git changed Python files" if diff else "Local Python source")

    def run_upload(self, name, data):
        return self._audit(lambda deadline: from_upload(name, data, self.limits, deadline), "Uploaded Python source")

    def _audit(self, loader, label):
        started = time.monotonic()
        deadline = started + self.limits.seconds
        error = ""
        try:
            scope = loader(deadline)
        except InputError as exc:
            scope, error = Scope(), str(exc)
        except (OSError, ValueError, UnicodeError, RecursionError):
            scope, error = Scope(), "Input could not be read within supported scope."
        redact = Redactor([*scope.files.items(), *scope.manifests.items(), *scope.baselines.items()])
        if redact.restricted:
            scope.coverage.limitations.append("Credential redaction volume exceeded the safe reporting budget.")
        trace = [Trace(
            agent="Audit coordinator", responsibility="Validate input, establish scan scope and schedule stages.",
            status=Status.FAILED if error else Status.SUCCESS,
            duration_ms=elapsed(started), detail=error,
        )]
        provider = Provider(
            self.ai and not redact.restricted and not error and not scope.coverage.limitations,
            self.llm, self.limits, deadline,
        )
        agents = (SecurityAgent(), QualityAgent(), SecretAgent())
        completed = set(scope.files)
        findings = []
        if scope.files:
            with ThreadPoolExecutor(max_workers=3, thread_name_prefix="codesentinel") as pool:
                jobs = [pool.submit(self._scan, agent, scope.files, redact, deadline) for agent in agents]
                for job in jobs:
                    result, step = job.result()
                    trace.append(step)
                    scope.coverage.mandatory.extend(result.tools)
                    completed &= result.completed
                    findings.extend(result.findings)
        else:
            for agent in agents:
                trace.append(stage(agent, Status.SKIPPED, time.monotonic(), ["Audit coordinator"],
                                   detail="No eligible Python source was readable."))
            scope.coverage.limitations.append("No eligible Python source was successfully loaded.")
        dependency = DependencyAgent()
        start = time.monotonic()
        dep_rows, dep_tool, notes = ([], ToolRecord(name="pip-audit", status=Status.SKIPPED), []) if error else \
            dependency.run(scope.manifests, self.dependency_lookup, redact, self.limits, deadline)
        trace.append(stage(dependency, dep_tool.status, start, ["Audit coordinator"],
                           tools=[dep_tool], findings=len(dep_rows)))
        if self.policy.dependency_required:
            if any(is_manifest(PurePosixPath(item.path).name) for item in scope.coverage.skipped):
                dep_tool = ToolRecord(name="pip-audit", status=Status.INCOMPLETE,
                                      detail="Some dependency manifests could not be read.")
                notes.append(dep_tool.detail)
            elif dep_tool.status == Status.SKIPPED and not error:
                dep_tool = ToolRecord(name="pip-audit", status=Status.SUCCESS, detail="No applicable exact pins.")
            scope.coverage.mandatory.append(dep_tool)
        findings.extend(dep_rows)
        for item in findings:
            if scope.changed is None:
                continue
            if item.file_path not in scope.changed:
                item.attribution = "unknown"
                continue
            ranges = scope.changed[item.file_path]
            item.attribution = "changed line" if any(
                start <= (item.end_line or item.line_number) and end >= item.line_number for start, end in ranges
            ) else "outside changed lines"
        secret_files = {item.file_path for item in findings if item.category == "secret"}
        secret_files.update(path for path in scope.files if path not in completed)
        for item in findings:
            if item.file_path in secret_files and item.category != "secret":
                item.snippet = "Source excerpt withheld."
        triage = TriageAgent()
        start = time.monotonic()
        findings, tools = triage.run(findings, provider, redact, secret_files)
        trace.append(stage(triage, advisory_status(tools), start,
                           [agent.name for agent in agents] + [dependency.name],
                           findings=len(findings), **advisory_trace(provider, tools)))
        if scope.changed is not None:
            trace.append(self._compare_baseline(scope, findings, agents, redact, deadline))
        start = time.monotonic()
        status, summary = self.policy.evaluate(findings, scope.coverage, len(completed), bool(error))
        trace.append(Trace(
            agent="Policy engine", responsibility="Apply deterministic severity and coverage rules.",
            status=Status.SUCCESS, duration_ms=elapsed(start), dependencies=[triage.name], detail=status.value,
        ))
        remediation = RemediationAgent()
        start = time.monotonic()
        proposals, calls, verification, attempts, retries, verification_ms = remediation.run(
            findings, {path: scope.files[path] for path in sorted(completed)}, scope.originals, secret_files,
            provider, redact, self.limits, deadline, self.policy,
        )
        trace.append(stage(remediation, advisory_status(calls), start, [triage.name, "Policy engine"],
                           retries=retries, **advisory_trace(provider, calls),
                           duration_ms=max(0, round(elapsed(start) - verification_ms, 2)),
                           detail=f"{attempts} edit attempts. Other findings receive manual guidance."))
        verification_status = (Status.SKIPPED if not attempts else
                               Status.INCOMPLETE if any(p.status == "incomplete" for p in proposals) else
                               Status.SUCCESS)
        trace.append(stage(
            VerificationAgent(), verification_status, start, [remediation.name], tools=verification,
            duration_ms=round(verification_ms, 2),
            detail=f"{sum(p.status == 'static verified' for p in proposals)} statically verified proposals. "
                   "Behavioural tests were not executed.",
        ))
        for item in findings:
            item.file_path = redact(item.file_path)
        for patch in proposals:
            patch.target_file = redact(patch.target_file)
        for skip in scope.coverage.skipped:
            skip.path = redact(skip.path)
        return AuditReport(
            scanned_files=sorted(redact(path) for path in completed), total_findings=len(findings), findings=findings,
            patches=proposals, quality_gate_passed=status == Gate.PASS, status=status,
            summary=f"{summary} {error}".strip(), scope=label, coverage=scope.coverage, trace=trace,
            security_threshold=self.policy.security, quality_threshold=self.policy.quality,
            dependency_required=self.policy.dependency_required, duration_ms=elapsed(started),
            provider_requests=provider.count, dependency_details=notes,
            review_details=scope.review_details,
        )

    def _scan(self, agent, files, redact, deadline):
        started = time.monotonic()
        try:
            result = agent.run(files, redact, self.limits, deadline)
        except Exception:
            result = ScanResult(tools=[
                ToolRecord(name=agent.name, status=Status.FAILED, detail="Unexpected scanner error.")
            ])
        return result, stage(agent, result.status, started, ["Audit coordinator"],
                             tools=result.tools, findings=len(result.findings))

    def _compare_baseline(self, scope, findings, agents, redact, deadline):
        started = time.monotonic()
        baseline_findings = []
        completed = set(scope.baselines)
        tools = []
        if scope.baselines:
            with ThreadPoolExecutor(max_workers=3, thread_name_prefix="codesentinel-baseline") as pool:
                jobs = [pool.submit(self._scan, agent, scope.baselines, redact, deadline) for agent in agents]
                for job in jobs:
                    result, _ = job.result()
                    completed &= result.completed
                    baseline_findings.extend(result.findings)
                    tools.extend(result.tools)
        by_rule = {}
        for item in correlate(baseline_findings):
            by_rule.setdefault((item.file_path, item.rule_id), set()).add((item.line_number, item.column))
        for item in findings:
            if item.category == "dependency":
                continue
            if item.file_path in scope.new_paths:
                item.baseline = "no base file"
            elif item.file_path not in completed:
                item.baseline = "unconfirmed"
            else:
                previous = by_rule.get((item.file_path, item.rule_id), set())
                for start, end, old_start in scope.unchanged[item.file_path]:
                    if start <= item.line_number <= (item.end_line or item.line_number) <= end:
                        if (old_start + item.line_number - start, item.column) in previous:
                            item.baseline = "matched on unchanged line"
                        break
                if item.baseline == "not reviewed":
                    item.baseline = "unconfirmed" if previous else "rule absent in base file"
        status = (Status.SKIPPED if not scope.baselines else Status.SUCCESS
                  if len(completed) == len(scope.baselines) else Status.INCOMPLETE)
        return Trace(
            agent="Git baseline comparison", responsibility="Compare deterministic evidence with baseline files.",
            status=status, duration_ms=elapsed(started), tools=tools, findings=len(baseline_findings),
            dependencies=["Audit coordinator", "Triage"],
            detail=f"{len(completed)}/{len(scope.baselines)} baseline files fully scanned.",
        )


def elapsed(started):
    return round((time.monotonic() - started) * 1000, 2)


def stage(agent, status, started, parents, **details):
    duration = details.pop("duration_ms", elapsed(started))
    return Trace(agent=agent.name, responsibility=agent.responsibility, status=status,
                 duration_ms=duration, dependencies=parents, **details)


def advisory_status(tools):
    return Status.INCOMPLETE if any(tool.status == Status.FAILED for tool in tools) else Status.SUCCESS


def advisory_trace(provider, tools):
    ordered = []
    for tool in tools:
        if tool.provider_attempted:
            ordered.append(f"{tool.provider_kind} request attempted")
        ordered.append(f"{tool.provider_kind}: {tool.provider_outcome}")
        if tool.provider_outcome != "response accepted":
            ordered.append("deterministic fallback")
    if not ordered:
        ordered.append("provider skipped: no eligible work" if provider.enabled else "deterministic execution")
    return {
        "tools": tools, "provider_requests": sum(tool.provider_attempted for tool in tools),
        "mode": "AI-assisted" if any(tool.provider_outcome == "response accepted" for tool in tools) else "local",
        "advisory_outcomes": list(dict.fromkeys(ordered)),
    }
