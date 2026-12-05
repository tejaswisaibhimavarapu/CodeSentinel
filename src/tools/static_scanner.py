"""Compatibility accessors for the supported local input and secret scanners."""
import time

from ..privacy import MASK, detect
from ..scope import Limits, changed_paths, local_scope


def scan_secrets(file_content):
    return [
        {"title": item.title, "line_number": item.line, "snippet": MASK, "severity": "HIGH"}
        for item in detect(file_content)
    ]


def iter_python_files(target):
    from pathlib import Path

    path = Path(target)
    scope = local_scope(target, Limits(), time.monotonic() + Limits.seconds)
    root = path.parent if path.is_file() else path
    return [root / name for name in scope.files]


def iter_diff_files(repo_path, base_ref="HEAD~1"):
    """Return added-line ranges for paths in the current Git review."""
    from pathlib import Path

    limits = Limits()
    return changed_paths(Path(repo_path), base_ref, time.monotonic() + limits.seconds, limits)
