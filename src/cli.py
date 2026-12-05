import argparse
import json
import sys
from pathlib import Path

from .orchestrator import AuditOrchestrator
from .policy import Policy
from .scope import Limits
from .state import Gate, Severity

EXIT_CODES = {Gate.PASS: 0, Gate.FAIL: 1, Gate.ERROR: 2, Gate.INCOMPLETE: 3}


def render(report, format_name):
    if format_name == "markdown":
        return report.to_markdown()
    payload = report.to_sarif() if format_name == "sarif" else report.model_dump(mode="json")
    return json.dumps(payload, ensure_ascii=True, indent=2) + "\n"


def escape_annotation(value, property_value=False):
    special = {"%": "%25", "\r": "%0D", "\n": "%0A"}
    if property_value:
        special.update({":": "%3A", ",": "%2C"})
    for char, escaped in special.items():
        value = value.replace(char, escaped)
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description="CodeSentinel Python code review and security audit")
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("--file", help="Python file or repository ZIP")
    targets.add_argument("--dir", help="Local directory or Git working tree")
    parser.add_argument("--diff", action="store_true", help="Review Python files changed from the Git baseline")
    parser.add_argument("--base-ref", default="HEAD~1")
    parser.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    parser.add_argument("--output", type=Path, help="Write the selected report format to a new file")
    parser.add_argument("--output-json", type=Path, help="Legacy JSON output option, or SARIF with --format sarif")
    parser.add_argument("--github-annotations", action="store_true")
    parser.add_argument("--security-threshold", choices=[item.value for item in Severity], default="HIGH")
    parser.add_argument("--quality-threshold", choices=[item.value for item in Severity] + ["OFF"], default="HIGH")
    parser.add_argument("--dependency-lookup", action="store_true", help="Send package names and versions to PyPI")
    parser.add_argument("--require-dependencies", action="store_true", help="Require successful PyPI lookup as applicable")
    parser.add_argument("--ai", action="store_true", help="Opt in to sending sanitized metadata and excerpts to Gemini")
    parser.add_argument("--max-files", type=int, default=Limits.files)
    parser.add_argument("--scanner-timeout", type=float, default=Limits.scanner_seconds)
    args = parser.parse_args(argv)
    if args.diff and not args.dir:
        parser.error("--diff requires --dir.")
    if args.output and args.output_json:
        parser.error("Specify one report output path.")
    try:
        limits = Limits(files=args.max_files, scanner_seconds=args.scanner_timeout)
    except ValueError as error:
        parser.error(str(error))
    target = args.file or args.dir
    path = Path(target)
    if (args.file and path.is_dir()) or (args.dir and path.is_file()):
        print("ERROR: Target does not match the selected input type.", file=sys.stderr)
        return EXIT_CODES[Gate.ERROR]
    report = AuditOrchestrator(
        limits=limits, ai=args.ai, dependency_lookup=args.dependency_lookup,
        policy=Policy(Severity(args.security_threshold),
                      None if args.quality_threshold == "OFF" else Severity(args.quality_threshold),
                      args.require_dependencies),
    ).run(target, diff=args.diff, base_ref=args.base_ref)
    if args.github_annotations:
        for item in report.findings:
            level = "error" if item.policy_blocking else "warning"
            filename = escape_annotation(item.file_path, property_value=True)
            message = escape_annotation(f"{item.title}: {item.description}")
            print(f"::{level} file={filename},line={item.line_number}::{message}", file=sys.stderr)
    output = render(report, args.format)
    if args.output or args.output_json:
        dest = args.output or args.output_json
        file_format = args.format if args.output or args.format == "sarif" else "json"
        try:
            with dest.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(output if file_format == args.format else render(report, file_format))
        except OSError:
            print("ERROR: Report output could not be created. Select a new writable filename.", file=sys.stderr)
            return EXIT_CODES[Gate.ERROR]
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace", newline="\n")
    print(output, end="")
    return EXIT_CODES[report.gate]


if __name__ == "__main__":
    sys.exit(main())
