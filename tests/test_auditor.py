
import pytest

from src.orchestrator import extract_json_object
from src.state import AuditReport, Finding, Severity
from src.tools.ast_parser import parse_python
from src.tools.patch_verifier import verify_patch_syntax
from src.tools.static_scanner import scan_secrets


def test_ast_parser_builds_call_graph():
    analysis = parse_python("def f():\n    g()\n\ndef g():\n    return 1\n")
    assert analysis.call_graph["f"] == ["g"]
    assert analysis.dangerous_usages == []


def test_ast_parser_detects_eval_with_context():
    analysis = parse_python("def f(value):\n    return eval(value)\n")
    assert analysis.dangerous_usages[0].line_number == 2
    assert analysis.dangerous_usages[0].function_name == "f"
    assert "eval(value)" in analysis.dangerous_usages[0].snippet


def test_ast_parser_detects_exec():
    analysis = parse_python("exec(user_input)\n")
    assert analysis.dangerous_usages[0].kind == "dangerous call: exec"


def test_ast_parser_detects_formatted_sql():
    source = "cursor.execute(f'SELECT * FROM users WHERE id={user_id}')\n"
    analysis = parse_python(source)
    assert analysis.dangerous_usages[0].kind == "formatted SQL execution"


def test_ast_parser_rejects_invalid_python():
    with pytest.raises(SyntaxError):
        parse_python("def broken(:\n")


def test_secret_scanner_detects_aws_key():
    findings = scan_secrets("AWS_KEY = 'AKIAABCDEFGHIJKLMNOP'\n")
    assert any(item["title"] == "AWS access key" for item in findings)


def test_secret_scanner_detects_private_key():
    findings = scan_secrets("-----BEGIN PRIVATE KEY-----\n")
    assert findings[0]["title"] == "private key"


def test_secret_scanner_detects_jwt():
    token = "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20
    assert any(item["title"] == "JWT or bearer token" for item in scan_secrets(token))


def test_patch_verifier_accepts_valid_code():
    valid, message = verify_patch_syntax("x = 1\n", "x = 2\n")
    assert valid is True
    assert message == "Syntax Valid"


def test_patch_verifier_rejects_unremediated_eval():
    valid, message = verify_patch_syntax(
        "return eval(value)\n",
        "def run(value):\n    return eval(value)\n",
        finding_kind="dangerous call: eval",
    )
    assert valid is False
    assert "Vulnerable node still present" in message


def test_patch_verifier_accepts_removed_eval():
    valid, message = verify_patch_syntax(
        "return eval(value)\n",
        "def run(value):\n    return value\n",
        finding_kind="dangerous call: eval",
    )
    assert valid is True
    assert message == "Remediated and Syntax Valid"


def test_extracts_markdown_wrapped_json():
    response = 'Model response:\n```json\n{"patched_code": "x = 1", "explanation": "safe"}\n```'
    assert extract_json_object(response) == {"patched_code": "x = 1", "explanation": "safe"}


def test_extract_json_returns_none_for_raw_diff():
    assert extract_json_object("```diff\n- eval(value)\n+ value\n```") is None


def test_sarif_export_matches_required_shape():
    finding = Finding(
        id="f-1",
        file_path="src\\unsafe.py",
        line_number=4,
        severity=Severity.HIGH,
        title="dangerous call: eval",
        description="Dynamic evaluation",
        cwe_id="CWE-95",
        snippet="eval(value)",
        source="static",
    )
    report = AuditReport(
        scanned_files=["src\\unsafe.py"],
        total_findings=1,
        findings=[finding],
        patches=[],
        quality_gate_passed=False,
        summary="failed",
    )
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "CWE-95"
    result = sarif["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/unsafe.py"


def test_patch_verifier_rejects_invalid_code():
    valid, message = verify_patch_syntax("x = 1\n", "if True:\nprint('bad')\n")
    assert valid is False
    assert "IndentationError" in message


