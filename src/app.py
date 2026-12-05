"""Local Streamlit workspace for reviewing CodeSentinel audit evidence."""
import base64
import hashlib
import os
from collections import Counter
from pathlib import Path

import streamlit as st

from src.cli import render
from src.orchestrator import AuditOrchestrator
from src.policy import Policy
from src.scope import Limits
from src.state import Gate, Severity

ROOT = Path(__file__).resolve().parents[1]
st.set_page_config(page_title="CodeSentinel", page_icon="🛡️", layout="wide")


def show_findings(report):
    items = report.findings
    if not items:
        st.info("No findings were collected. Check Overview for scan coverage.")
        return
    a, b, c = st.columns(3)
    categories = a.multiselect("Category", sorted({item.category for item in items}))
    severities = b.multiselect("Scanner severity", [item.value for item in Severity])
    scanners = c.multiselect("Scanner", sorted({scanner for item in items for scanner in item.scanners}))
    paths = st.multiselect("File", sorted({item.file_path for item in items}))
    query = st.text_input("Search by rule, title or path").casefold()
    result = [
        item for item in items if (not categories or item.category in categories)
        and (not severities or item.severity.value in severities)
        and (not scanners or set(scanners).intersection(item.scanners))
        and (not paths or item.file_path in paths)
        and query in f"{item.rule_id} {item.title} {item.file_path}".casefold()
    ]
    st.caption(f"{len(result)} of {len(items)} findings")
    if not result:
        return
    for item in result[:50]:
        with st.expander(f"{item.severity.value} · {item.title} · {item.file_path}:{item.line_number}"):
            st.text(f"{item.rule_id} · {item.category} · Confidence {item.confidence} · {', '.join(item.scanners)}")
            st.text(item.description)
            st.code(item.snippet)
            st.text(item.remediation)
            st.caption(f"Policy blocking: {item.policy_blocking} · Verification: {item.verification} · {item.attribution}")
            if item.baseline != "not reviewed":
                st.text(f"Baseline: {item.baseline}")
            if item.ai_severity:
                st.text(f"AI advisory ({item.ai_severity.value})")
                st.text(item.ai_explanation)
    if len(result) > 50:
        st.info("The first 50 matches are shown. Filter further or download the full report.")


def show_patches(report):
    st.caption("Proposals require manual review. The policy gate evaluates the original source.")
    edits = [patch for patch in report.patches if patch.mode != "guidance"]
    if not edits:
        st.info("No patch was proposed. Remediation guidance is available with findings.")
    for patch in edits:
        with st.expander(f"{patch.status.title()} · {patch.target_file}", expanded=True):
            st.text(f"{patch.mode} proposal · Behavioural verification {patch.behaviour}")
            st.text(f"Patch applicability: {patch.applicability}")
            st.text(patch.remediation_explanation)
            for text in (patch.expected_improvement, patch.assumptions, patch.compatibility, *patch.checks):
                if text:
                    st.text(text)
            if patch.introduced_rules:
                st.text("Introduced rules: " + ", ".join(patch.introduced_rules))
            if patch.diff:
                st.code(patch.diff, language="diff")
            if patch.patch_bytes_b64:
                st.download_button("Download verified patch", base64.b64decode(patch.patch_bytes_b64),
                                   f"{patch.finding_id}.patch", "application/octet-stream")
            if len(patch.attempts) > 1:
                st.caption("Verification feedback by attempt")
                for index, attempt in enumerate(patch.attempts, 1):
                    st.text(f"{index}. " + " · ".join(attempt))


def show_overview(report):
    message = f"{report.gate.value} · {report.summary}"
    {Gate.PASS: st.success, Gate.FAIL: st.error, Gate.INCOMPLETE: st.warning, Gate.ERROR: st.error}[report.gate](message)
    cards = st.columns(4)
    cards[0].metric("Files scanned", f"{len(report.scanned_files)} / {report.coverage.eligible}")
    cards[1].metric("Findings", report.total_findings)
    cards[2].metric("Policy violations", report.blocking_findings)
    cards[3].metric("Verified proposals", sum(item.status == "static verified" for item in report.patches))
    st.caption(f"{report.scope} · {report.coverage.discovered} files discovered · "
               f"{report.coverage.bytes_analyzed:,} bytes analyzed · {report.duration_ms / 1000:.2f} s")
    st.write("Mandatory scanner coverage")
    if report.coverage.mandatory:
        st.dataframe([tool.model_dump(mode="json") for tool in report.coverage.mandatory], hide_index=True)
    else:
        st.info("No mandatory scanners completed.")
    for detail in report.coverage.limitations:
        st.text(detail)
    if report.coverage.skipped:
        with st.expander(f"Skipped paths ({len(report.coverage.skipped)})"):
            st.dataframe([item.model_dump() for item in report.coverage.skipped], hide_index=True)
    if report.findings:
        counts = Counter((item.category, item.severity.value) for item in report.findings)
        st.dataframe(
            [{"Category": category, "Severity": severity, "Findings": count}
             for (category, severity), count in sorted(counts.items())], hide_index=True,
        )
    if report.dependency_details:
        with st.expander("Dependency inventory and advisory coverage"):
            for note in report.dependency_details:
                st.text(note)
    if report.scope.startswith("Git"):
        st.write("Changed-line attribution")
        for note in report.review_details:
            st.caption(note)
        st.dataframe([{"Attribution": label, "Findings": count}
                      for label, count in Counter(item.attribution for item in report.findings).items()],
                     hide_index=True)


def show_trace(report):
    st.caption(f"{report.provider_requests} provider requests")
    for step in report.trace:
        with st.expander(f"{step.agent} · {step.status.value} · {step.duration_ms:.0f} ms"):
            st.text(step.responsibility)
            st.caption(f"{step.mode} · Findings {step.findings} · Retries {step.retries}")
            if step.advisory_outcomes:
                st.caption(f"{step.provider_requests} provider requests · " + " · ".join(step.advisory_outcomes))
            if step.dependencies:
                st.caption("Depends on " + ", ".join(step.dependencies))
            if step.detail:
                st.text(step.detail)
            if step.tools:
                st.dataframe([tool.model_dump(mode="json") for tool in step.tools], hide_index=True)


def show_reports(report):
    st.caption(f"Export the current {report.gate.value} audit with findings and coverage.")
    columns = st.columns(3)
    for column, format_name, extension, mime in zip(
        columns, ("markdown", "json", "sarif"), ("md", "json", "sarif"),
        ("text/markdown", "application/json", "application/sarif+json"),
    ):
        column.download_button(f"Download {format_name.upper()}", render(report, format_name),
                               f"codesentinel-audit.{extension}", mime, on_click="ignore")


st.title("CodeSentinel")
st.caption("Python code review, security findings, and independent patch verification")
local_paths = os.getenv("CODESENTINEL_LOCAL_PATHS") == "1"
with st.sidebar:
    st.header("Audit setup")
    modes = ["Vulnerable demo", "Clean demo", "Upload Python or ZIP"]
    if local_paths:
        modes += ["Local file or directory", "Git diff"]
    mode = st.selectbox("Source", modes)
    upload = st.file_uploader("Python source or repository ZIP", type=["py", "zip"]) \
        if mode.startswith("Upload") else None
    target = st.text_input("Explicit local path") if mode in {"Local file or directory", "Git diff"} else ""
    base = st.text_input("Baseline commit or ref", "HEAD~1") if mode == "Git diff" else ""
    with st.expander("Policy and limits"):
        security = st.selectbox("Block security findings at", [item.value for item in Severity], index=1)
        quality = st.selectbox("Block quality findings at", [item.value for item in Severity] + ["OFF"], index=1)
        files = st.number_input("Maximum Python files", min_value=1, max_value=250, value=250)
        dependency = st.checkbox("Look up dependency advisories")
        if dependency:
            st.caption("Exact package names and versions are sent to PyPI.")
    ai = st.checkbox("Enable Gemini assistance")
    if ai:
        st.caption("Gemini receives selected finding metadata and small, redacted excerpts for supported patches.")
    run = st.button("Run audit", type="primary", width="stretch")
    if not local_paths:
        st.caption("Local path and Git review are available in the CLI.")

upload_data = upload.getvalue() if upload else None
upload_key = (upload.name, hashlib.sha256(upload_data).hexdigest()) if upload else None
settings = (mode, upload_key, target, base, security, quality, files, dependency, ai)
if st.session_state.get("audit_settings") != settings:
    st.session_state.pop("audit_report", None)
if run:
    st.session_state.pop("audit_report", None)
    if mode.startswith("Upload") and upload is None:
        st.warning("Choose a Python file or ZIP first.")
    else:
        engine = AuditOrchestrator(
            limits=Limits(files=files),
            policy=Policy(Severity(security), None if quality == "OFF" else Severity(quality)),
            ai=ai, dependency_lookup=dependency,
        )
        with st.spinner("Running analysis and verification…", show_time=True):
            if upload is not None:
                report = engine.run_upload(upload.name, upload_data)
            else:
                if mode.endswith("demo"):
                    target = str(ROOT / "examples" / mode.split()[0].lower())
                report = engine.run(target, diff=mode == "Git diff", base_ref=base)
        st.session_state["audit_report"] = report
        st.session_state["audit_settings"] = settings

if "audit_report" in st.session_state:
    report = st.session_state["audit_report"]
    page = st.radio("Audit workspace", ("Overview", "Findings", "Patches", "Agent execution", "Reports"),
                    horizontal=True, label_visibility="collapsed")
    {"Overview": show_overview, "Findings": show_findings, "Patches": show_patches,
     "Agent execution": show_trace, "Reports": show_reports}[page](report)
else:
    st.info("Run a keyless demo or choose a Python file or ZIP in Audit setup.")
