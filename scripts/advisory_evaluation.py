"""Compare local guidance with a scripted provider on the same synthetic findings."""
import json
from pathlib import Path

from src.orchestrator import AuditOrchestrator

TLS = Path(__file__).resolve().parents[1] / "examples/vulnerable/transport.py"
CASES = {
    "tls": (TLS.read_text(encoding="utf-8"), "B501", None, "TLS certificate verification"),
    "json": ("import json\n\ndef parse(text):\n    return eval(text)\n",
             "B307", "    return json.loads(text)", "Parse JSON rather than evaluating Python."),
    "sqlite": ("import sqlite3\n\ndef fetch(db: sqlite3.Connection, key):\n"
               "    return db.execute(f'SELECT 1 WHERE 1 = {key}')\n",
               "B608", "    return db.execute('SELECT 1 WHERE 1 = ?', (key,))", "Bind the SQLite value separately."),
}


def compare(case, source, rule, replacement, explanation):
    captured = []
    def mocked(_, payload, timeout):
        request = json.loads(payload)
        if "context" not in request:
            return {"finding_id": request["finding_id"], "severity": "LOW",
                    "explanation": explanation, "potential_false_positive": False}
        captured.append((request, timeout))
        edit = replacement
        if case == "sqlite" and len(captured) == 1:
            edit = replacement.replace("?", "%s")
        return {"finding_id": request["finding_id"], "target_file": request["target_file"], "replacement": edit,
                "explanation": explanation, "assumptions": "Controlled fixture.", "compatibility": "Fixture only."}

    rows = {}
    for mode, engine in (("local", AuditOrchestrator()), ("mocked", AuditOrchestrator(ai=True, llm=mocked))):
        result = engine.run_upload(f"{case}.py", source.encode())
        finding = next(item for item in result.findings if item.rule_id == rule)
        action = next(patch for patch in result.patches if patch.finding_id == finding.id)
        rows[mode] = {
            "gate": result.gate.value, "open": finding.lifecycle == "open", "advice": finding.ai_explanation,
            "guidance": action.remediation_explanation, "patch_status": action.status,
            "applicability": action.applicability, "introduced_rules": action.introduced_rules,
            "attempts": [attempt[0] for attempt in action.attempts],
            "requests": result.provider_requests, "elapsed_ms": result.duration_ms,
        }
    rows["payload_rubric"] = {
        "all_edit_requests_have_limited_context": all(
            len(request["context"]["nearby"]) <= 2500 and not any(k in request for k in ("full_source", "files"))
            for request, _ in captured
        ),
        "timeouts_within_budget": all(0.5 <= timeout <= 8 for _, timeout in captured),
        "retry_received_rejection_feedback": len(captured) > 1 and bool(captured[1][0]["verification_feedback"]),
    }
    return rows


def main():
    evidence = {name: compare(name, *spec) for name, spec in CASES.items()}
    print(json.dumps(evidence, indent=2))
    return int(not (
        all(row["local"]["gate"] == row["mocked"]["gate"] == "FAIL" and row["mocked"]["open"]
            and row["mocked"]["applicability"] == "applicable" and not row["mocked"]["introduced_rules"]
            for row in evidence.values())
        and evidence["sqlite"]["mocked"]["attempts"] == ["rejected", "static verified"]
        and evidence["sqlite"]["payload_rubric"]["retry_received_rejection_feedback"]
    ))


if __name__ == "__main__":
    raise SystemExit(main())
