"""Opt-in PyPI advisory lookup of direct, exact pins via pip-audit."""
import re
import tempfile
import time
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .scanning import finding, subprocess_json
from .state import Severity, Status, ToolRecord


class DependencyAgent:
    name = "Dependency risk"
    responsibility = "Inventory dependency manifests and optionally check exact pins against PyPI advisories."

    def run(self, manifests, enabled, redact, limits, deadline):
        start = time.monotonic()
        notes = []
        pins = {}
        unresolved = 0
        for path, content in manifests.items():
            name = Path(path).name
            if name != "requirements.txt" and not name.startswith("requirements-"):
                notes.append(f"{redact(path)}: unsupported manifest.")
                unresolved += 1
                continue
            for number, raw in enumerate(content.splitlines(), 1):
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    req = Requirement(line)
                    spec = list(req.specifier)
                    if (req.url or req.marker or req.extras or len(spec) != 1 or spec[0].operator != "=="
                            or not re.fullmatch(r"[a-zA-Z0-9.]+", spec[0].version)
                            or redact(req.name) != req.name or redact(spec[0].version) != spec[0].version):
                        raise InvalidRequirement
                except InvalidRequirement:
                    notes.append(f"{redact(path)}:{number}: unpinned or unsupported dependency declaration.")
                    unresolved += 1
                    continue
                pins.setdefault((canonicalize_name(req.name), spec[0].version), []).append((path, number))
        if not enabled or not pins:
            if not manifests:
                notes.append("No supported dependency manifests found.")
            elif not enabled:
                notes.append(f"Advisory lookup skipped. {len(pins)} distinct exact pins inventoried.")
            status = Status.INCOMPLETE if enabled and unresolved else Status.SKIPPED
            return [], ToolRecord(name="pip-audit", status=status, detail=" ".join(notes[-1:])), notes
        if len(pins) > 80:
            notes.append("Advisory lookup skipped because the exact-pin budget was exceeded.")
            return [], ToolRecord(name="pip-audit", status=Status.INCOMPLETE, detail=notes[-1]), notes
        rows = []
        try:
            with tempfile.TemporaryDirectory(prefix="codesentinel-deps-") as directory:
                reqs = Path(directory) / "pins.txt"
                reqs.write_text("".join(f"{name}=={version}\n" for name, version in pins), encoding="utf-8")
                payload, tool = subprocess_json(
                    "pip_audit", ["--disable-pip", "--no-deps", "--progress-spinner", "off",
                                  "--cache-dir", str(Path(directory) / "cache"),
                                  "--vulnerability-service", "pypi", "-r", str(reqs), "-f", "json"],
                    directory, limits, deadline,
                )
            if tool.status == Status.SUCCESS:
                seen = set()
                for entry in payload["dependencies"]:
                    if "skip_reason" in entry:
                        unresolved += 1
                        continue
                    key = (canonicalize_name(entry["name"]), entry["version"])
                    if key not in pins or not isinstance(entry["vulns"], list):
                        raise ValueError
                    seen.add(key)
                    for advisory in entry["vulns"]:
                        advisory_id = advisory["id"]
                        fix = ", ".join(advisory["fix_versions"]) or "none listed"
                        for path, number in pins[key]:
                            rows.append(finding(
                                path, number, advisory_id, f"{key[0]} {key[1]} · {advisory_id}",
                                f"PyPI advisory. Fixed versions: {fix}.", Severity.HIGH, "pip-audit", redact,
                                category="dependency", confidence="HIGH", snippet="Exact package pin.",
                                remediation="Review the advisory and upgrade to a supported fixed version.",
                            ))
                if seen != pins.keys() or unresolved:
                    tool.status = Status.INCOMPLETE
                tool.scanned = len(seen)
                notes.append(f"PyPI advisory coverage: {len(seen)}/{len(pins)} exact pins. Transitive dependencies excluded.")
            else:
                notes.append(f"Advisory lookup unavailable. {tool.detail}")
        except (KeyError, TypeError, ValueError, AttributeError, OSError):
            tool = ToolRecord(name="pip-audit", status=Status.FAILED, detail="Lookup response could not be validated.")
            notes.append(tool.detail)
        tool.duration_ms = (time.monotonic() - start) * 1000
        return rows, tool, notes
