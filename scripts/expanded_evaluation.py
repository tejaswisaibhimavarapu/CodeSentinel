"""Hand-labelled source fixtures for the expanded static evaluation."""
import time
from dataclasses import dataclass

from scripts.evaluate import Case, as_zip, performance
from src.orchestrator import AuditOrchestrator
from src.privacy import Redactor
from src.scanning import AST_RULES, external_scan
from src.scope import Limits
from src.tools.ast_parser import parse_python


@dataclass(frozen=True)
class Scenario(Case):
    # Mark uncertain or unsupported cases before running scanners.
    mandatory: bool = True


CASES = (
    Scenario("scope/module_unrelated.py", "def identity(eval):\n    return eval\nVALUE = eval('1')\n", ((3, "B307"),)),
    Scenario("scope/parameter.py", "def convert(eval):\n    return eval('1')\n", mandatory=False),
    Scenario("scope/closure.py", "def outer():\n    def inner():\n        return eval('1')\n    return inner\n", ((3, "B307"),)),
    Scenario("scope/captured.py", "def outer(eval):\n    def inner():\n        return eval('1')\n    return inner\n", mandatory=False),
    Scenario("scope/global.py", "def read():\n    global eval\n    return eval('1')\n", ((3, "B307"),)),
    Scenario("scope/nonlocal.py", "def outer():\n    from builtins import eval as parse\n"
             "    def read():\n        nonlocal parse\n        return parse('1')\n    return read\n", ((5, "B307"),)),
    Scenario("scope/class_member.py", "class Example:\n    def eval(self, value):\n        return value\n"
             "    def parse(self):\n        return eval('1')\n", ((5, "B307"),)),
    Scenario("scope/class_body.py", "class Example:\n    from builtins import eval as parse\n    value = parse('1')\n",
             ((3, "B307"),)),
    Scenario("scope/class_namespace.py", "class Example:\n    eval = int\n    value = eval('1')\n", mandatory=False),
    Scenario("scope/comprehension.py", "def convert(parsers):\n    return [eval('1') for eval in parsers]\n",
             mandatory=False),
    Scenario("scope/conditional.py", "def select(option):\n    if option:\n        from builtins import eval as parse\n"
             "        return parse('1')\n", ((4, "B307"),), mandatory=False),
    Scenario("scope/default_expression.py", "def parse(value=eval('1')):\n    return value\n", ((1, "B307"),)),
    Scenario("scope/local_import.py", "def read():\n    from builtins import eval as parse\n    return parse('1')\n",
             ((3, "B307"),)),
    Scenario("aliases/module.py", "import builtins as py\nVALUE = py.eval('1')\n", ((2, "B307"),)),
    Scenario("aliases/exec.py", "from builtins import exec as run_locally\nrun_locally('answer = 1')\n", ((2, "B102"),)),
    Scenario("aliases/rebound.py", "from builtins import eval as parse\nparse = int\nVALUE = parse('1')\n",
             mandatory=False),
    Scenario("aliases/os_command.py", "import os as host\n\ndef run(command):\n    return host.system(command)\n",
             ((4, "B605"),)),
    Scenario("aliases/os_attribute.py", "import os\nVALUE = os.name\n"),
    Scenario("aliases/two_paths/first.py", "VALUE = eval('2')\n", ((1, "B307"),)),
    Scenario("other/two_paths/first.py", "VALUE = eval('3')\n", ((1, "B307"),)),
    Scenario("sql/select.py", "def load(cur, value):\n    return cur.execute(f'SELECT word WHERE id={value}')\n",
             ((2, "B608"),)),
    Scenario("sql/update.py", "def update(cur, value):\n    return cur.execute(f'UPDATE demo SET word={value}')\n",
             ((2, "B608"),)),
    Scenario("sql/parameterized.py", "def load(cur, value):\n    return cur.execute('SELECT word WHERE id=?', (value,))\n"),
    Scenario("sql/identifier.py", "def load(cur, table):\n    return cur.execute(f'SELECT word FROM {table}')\n",
             ((2, "B608"),)),
    Scenario("sql/log_message.py", "def show(logger, value):\n    return logger.info(f'SELECT {value}')\n", mandatory=False),
    Scenario("transport/unsafe.py", "import requests\n\ndef load(url):\n    return requests.get(url, verify=False, timeout=5)\n",
             ((4, "B501"),)),
    Scenario("transport/alias.py", "import requests as client\n\ndef load(url):\n    return client.get(url, verify=False, timeout=5)\n",
             ((4, "B501"),)),
    Scenario("transport/checked.py", "import requests\n\ndef load(url):\n    return requests.get(url, verify=True, timeout=5)\n"),
    Scenario("transport/timeout.py", "import requests\n\ndef load(url):\n    return requests.get(url)\n", ((4, "B113"),)),
    Scenario("transport/bandit_comment.py", "import requests\n\ndef load(url):\n"
             "    return requests.get(url, verify=False, timeout=5)  # nosec B501\n", ((4, "B501"),)),
    Scenario("insecure/md5.py", "import hashlib\nDIGEST = hashlib.md5(b'demo').hexdigest()\n", ((2, "B324"),)),
    Scenario("insecure/sha256.py", "import hashlib\nDIGEST = hashlib.sha256(b'demo').hexdigest()\n"),
    Scenario("insecure/temp_name.py", "import tempfile\nNAME = tempfile.mktemp()\n", ((2, "B306"),)),
    Scenario("insecure/randomness.py", "import random\nVALUE = random.random()\n", ((2, "B311"),)),
    Scenario("insecure/secrets_module.py", "import secrets\nVALUE = secrets.token_hex(16)\n"),
    Scenario("secrets/assignment.py", "APP_TOKEN = 'synthetic-benchmark-value-002'\n", ((1, "CS-SECRET"),)),
    Scenario("secrets/database.py", "URL = 'postgresql://example:synthetic-eval-003@localhost/demo'\n", ((1, "CS-SECRET"),)),
    Scenario("secrets/placeholder.py", "APP_TOKEN = 'your_token_here'\n", mandatory=False),
    Scenario("secrets/environment.py", "import os\nAPP_TOKEN = os.getenv('APP_TOKEN')\n"),
    Scenario("quality/unused.py", "import math\nANSWER = 3\n", ((1, "F401"),)),
    Scenario("quality/noqa.py", "import math  # noqa: F401\nANSWER = 3\n", ((1, "F401"),)),
    Scenario("quality/undefined.py", "def read():\n    return value\n", ((2, "F821"),)),
    Scenario("quality/negative.py", "def read(value):\n    return value\n"),
    Scenario("advanced/getattr.py", "import builtins\nPARSE = getattr(builtins, 'eval')\nVALUE = PARSE('1')\n",
             ((3, "B307"),), mandatory=False),
    Scenario("advanced/user_class.py", "class Converter:\n    def eval(self, text):\n        return int(text)\n"
             "VALUE = Converter().eval('1')\n", mandatory=False),
    Scenario("advanced/attribute_path.py", "import json\nVALUE = json.loads('1')\n"),
)


def keys(findings):
    return {(item.file_path, item.line_number, item.rule_id) for item in findings}


def scores(expected, actual):
    tp, fp, fn = len(expected & actual), len(actual - expected), len(expected - actual)
    return {
        "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0,
    }


def scanner_comparison(sources, expected, report):
    # Only compare the common objective space covered by the custom AST scanner.
    rules = {rule for rule, _, _ in AST_RULES.values()}
    expected = {item for item in expected if item[2] in rules}
    start = time.perf_counter()
    ast_rows = [(path, usage.line_number, AST_RULES[usage.kind][0])
                for path, source in sources.items() for usage in parse_python(source).dangerous_usages]
    ast_ms = (time.perf_counter() - start) * 1000
    limits = Limits()
    redact = Redactor(sources.items())
    bandit = external_scan("bandit", sources, redact, limits, time.monotonic() + limits.seconds)
    bandit_rows = [(item.file_path, item.line_number, item.rule_id) for item in bandit.findings if item.rule_id in rules]
    consolidated = [(item.file_path, item.line_number, item.rule_id) for item in report.findings if item.rule_id in rules]

    def row(entries, duration_ms, files):
        return {**scores(expected, set(entries)), "findings": len(entries), "unique_locations": len(set(entries)),
                "duration_ms": round(duration_ms, 2), "files_scanned": files}

    return {
        "included_rules": sorted(rules), "expected_locations": len(expected),
        "ast": row(ast_rows, ast_ms, len(sources)),
        "bandit": row(bandit_rows, bandit.tools[0].duration_ms, len(bandit.completed)),
        "consolidated": row(consolidated, report.duration_ms, len(report.scanned_files)),
        "shared_locations": len(set(ast_rows) & set(bandit_rows)),
        "ast_only_locations": len(set(ast_rows) - set(bandit_rows)),
        "bandit_only_locations": len(set(bandit_rows) - set(ast_rows)),
        "duplicate_rows_removed": len(ast_rows) + len(bandit_rows) - len(consolidated),
        "bandit_status": bandit.status.value,
    }


def expanded_evaluation():
    engine = AuditOrchestrator()
    report = engine.run_upload("expanded.zip", as_zip(CASES))
    sources = {case.path: case.source for case in CASES}
    expected = {(case.path, line, rule) for case in CASES for line, rule in case.expected}
    mandatory = {(case.path, line, rule) for case in CASES if case.mandatory for line, rule in case.expected}
    actual = keys(report.findings)
    partial = AuditOrchestrator(limits=Limits(file_bytes=64)).run_upload(
        "expanded-partial.zip", as_zip([Case("clean.py", "VALUE = 1\n"), Case("large.py", "#" * 80)]),
    )
    scoped = engine.run_upload("scope.py", CASES[0].source.encode())
    comparisons = scanner_comparison(sources, expected, report)
    return {
        **scores(expected, actual),
        "fixture_files": len(CASES), "mandatory_locations": len(mandatory),
        "coverage_complete": report.coverage_complete and comparisons["bandit_status"] == "success",
        "missing_mandatory": sorted(mandatory - actual),
        "missed_findings": sorted(expected - actual), "unmatched_findings": sorted(actual - expected),
        "category_results": {
            category: scores({item for item in expected if category_of(item[2]) == category},
                             keys(item for item in report.findings if item.category == category))
            for category in ("security", "secret", "quality")
        },
        "gates": {"mixed": {"actual": report.gate.value, "expected": "FAIL"},
                  "partial": {"actual": partial.gate.value, "expected": "INCOMPLETE"},
                  "lexical": {"actual": scoped.gate.value, "expected": "FAIL"}},
        "performance": performance(report), "scanner_comparison": comparisons,
    }


def category_of(rule):
    if rule == "CS-SECRET" or rule in {"B105", "B106", "B107"}:
        return "secret"
    if rule.startswith("F"):
        return "quality"
    return "security"
