"""Bounded ingestion of Python source and dependency manifests."""
import hashlib
import io
import math
import os
import re
import stat
import subprocess
import time
import tokenize
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .state import Coverage, SkippedFile

EXCLUDES = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "build", "dist", ".tools",
    "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".tox", ".nox", "site-packages",
}
MANIFESTS = {"requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile", "Pipfile.lock", "uv.lock"}
HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
BAD_WINDOWS = re.compile(r'[<>:"|?*\x00-\x1f\ud800-\udfff]|(?:^|/)(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:[./]|$)', re.I)


class InputError(ValueError):
    pass


@dataclass(frozen=True)
class Limits:
    files: int = 250
    file_bytes: int = 256_000
    total_bytes: int = 4_000_000
    entries: int = 4000
    archive_bytes: int = 12_000_000
    expanded_bytes: int = 24_000_000
    seconds: float = 60
    scanner_seconds: float = 20
    provider_payload: int = 6000
    provider_requests: int = 8
    patch_retries: int = 1

    def __post_init__(self):
        positive = (self.files, self.file_bytes, self.total_bytes, self.entries, self.archive_bytes,
                    self.expanded_bytes, self.seconds, self.scanner_seconds, self.provider_payload)
        if (min(positive) <= 0 or not all(math.isfinite(value) for value in positive)
                or min(self.provider_requests, self.patch_retries) < 0):
            raise ValueError("Audit limits must be positive and retry and request budgets nonnegative.")


@dataclass
class OriginalSource:
    data: bytes
    encoding: str


@dataclass
class Scope:
    files: dict[str, str] = field(default_factory=dict)
    originals: dict[str, OriginalSource] = field(default_factory=dict)
    manifests: dict[str, str] = field(default_factory=dict)
    coverage: Coverage = field(default_factory=Coverage)
    changed: dict[str, list[tuple[int, int]]] | None = None
    review_details: list[str] = field(default_factory=list)
    baselines: dict[str, str] = field(default_factory=dict)
    unchanged: dict[str, list[tuple[int, int, int]]] = field(default_factory=dict)
    new_paths: set[str] = field(default_factory=set)

    def skip(self, path: str, reason: str, affects_coverage: bool = False):
        self.coverage.skipped.append(SkippedFile(path=path, reason=reason, affects_coverage=affects_coverage))


def valid_relative(name: str) -> bool:
    parts = name.split("/")
    return (
        bool(name) and "\\" not in name and not BAD_WINDOWS.search(name)
        and all(part and part not in {".", ".."} and part == part.rstrip(". ") for part in parts)
        and not PurePosixPath(name).is_absolute()
    )


def is_manifest(name: str) -> bool:
    return name in MANIFESTS or (name.startswith("requirements-") and name.endswith(".txt"))


def is_python(name: str) -> bool:
    return PurePosixPath(name).suffix.lower() == ".py"


def is_link(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def normalize_python(data, encoding):
    source = data.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    lines = source.split("\n")
    for index, line in enumerate(lines[:2]):
        if re.match(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+", line):
            lines[index] = re.sub(r"(coding[:=][ \t]*)[-\w.]+", r"\g<1>utf-8", line, count=1)
    return "\n".join(lines)


def decode_python(data):
    encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
    return normalize_python(data, encoding), encoding


def ingest(scope: Scope, name: str, data: bytes, limits: Limits):
    python = is_python(name)
    if python:
        scope.coverage.eligible += 1
    if len(data) > limits.file_bytes:
        scope.skip(name, "Coverage resource limit exceeded.", python)
        return
    try:
        source, encoding = decode_python(data) if python else (data.decode("utf-8-sig"), "utf-8-sig")
    except (UnicodeError, LookupError, SyntaxError):
        scope.skip(name, "Source encoding could not be decoded.", python)
        return
    if python and not source.strip(" \t\f\n"):
        scope.coverage.eligible -= 1
        scope.skip(name, "Empty Python file has no analyzable source.")
        return
    if len(scope.files) + len(scope.manifests) >= limits.files or scope.coverage.bytes_analyzed + len(data) > limits.total_bytes:
        scope.skip(name, "Coverage resource limit exceeded.", python)
        return
    if python:
        scope.files[name] = source
        scope.originals[name] = OriginalSource(data, encoding)
    else:
        scope.manifests[name] = source
    scope.coverage.bytes_analyzed += len(data)
    scope.coverage.lines_analyzed += len(source.splitlines())


def from_zip(data: bytes, limits: Limits, deadline: float) -> Scope:
    if not data or len(data) > limits.archive_bytes:
        raise InputError("ZIP is empty or exceeds the archive size limit.")
    scope = Scope()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > limits.entries or sum(item.file_size for item in entries) > limits.expanded_bytes:
                raise InputError("ZIP exceeds entry count or expanded size limits.")
            seen: dict[str, bool] = {}
            for item in entries:
                name = item.filename.removesuffix("/")
                kind = stat.S_IFMT(item.external_attr >> 16)
                if (item.orig_filename != item.filename or not valid_relative(name) or name.casefold() in seen
                        or kind not in (0, stat.S_IFREG, stat.S_IFDIR) or item.flag_bits & 1
                        or (kind == stat.S_IFDIR and not item.is_dir())
                        or (kind == stat.S_IFREG and item.is_dir())):
                    raise InputError("ZIP contains an unsafe, duplicate, linked or encrypted entry.")
                seen[name.casefold()] = item.is_dir()
            for name in seen:
                if any(seen.get(parent.as_posix()) is False for parent in PurePosixPath(name).parents):
                    raise InputError("ZIP contains a file and directory path conflict.")
            for item in sorted(entries, key=lambda entry: entry.filename):
                if time.monotonic() >= deadline:
                    scope.coverage.limitations.append("ZIP ingestion exceeded the audit deadline.")
                    break
                if item.is_dir():
                    continue
                name = item.filename
                scope.coverage.discovered += 1
                if any(part.lower() in EXCLUDES for part in PurePosixPath(name).parts[:-1]):
                    scope.skip(name, "Excluded directory.")
                elif is_python(name) or is_manifest(PurePosixPath(name).name):
                    with archive.open(item) as entry:
                        ingest(scope, name, entry.read(limits.file_bytes + 1), limits)
                else:
                    scope.skip(name, "Unsupported file type.")
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError) as error:
        raise InputError("ZIP could not be read.") from error
    return scope


def from_upload(name: str, data: bytes, limits: Limits, deadline: float) -> Scope:
    name = Path(name).name
    if name.lower().endswith(".zip"):
        return from_zip(data, limits, deadline)
    if not valid_relative(name) or not is_python(name):
        raise InputError("Upload a Python file or a ZIP archive.")
    scope = Scope()
    scope.coverage.discovered = 1
    ingest(scope, name, data, limits)
    return scope


def git_output(root: Path, args: list[str], deadline: float, limits: Limits, allowed=(0,), max_bytes=None) -> bytes:
    timeout = min(limits.scanner_seconds, deadline - time.monotonic())
    if timeout <= 0:
        raise InputError("Git review exceeded the audit deadline.")
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")
    capacity = max_bytes if max_bytes is not None else limits.total_bytes * 4
    try:
        with subprocess.Popen(
            ["git", "--no-pager", "-c", "core.fsmonitor=false", "-C", str(root), *args],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        ) as process, ThreadPoolExecutor(max_workers=1) as pool:
            reader = pool.submit(process.stdout.read, capacity + 1)
            try:
                data = reader.result(timeout=timeout)
                if len(data) > capacity:
                    raise InputError("Git output exceeded the review limit.")
                if process.wait(timeout=max(0.01, deadline - time.monotonic())) not in allowed:
                    raise InputError("Git could not read the repository or baseline ref.")
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, TimeoutError, subprocess.SubprocessError) as error:
        raise InputError("Git is unavailable or the review timed out.") from error
    return data


def baseline_tree(root: Path, base: str, deadline: float, limits: Limits) -> dict[str, str]:
    git_dir = root / ".git"
    if not git_dir.is_dir() or is_link(git_dir):
        raise InputError("Select the root of a regular Git checkout.")
    oid = git_output(root, ["rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"], deadline, limits)
    oid = oid.strip().decode("ascii")
    if not re.fullmatch(r"[0-9a-f]{40,64}", oid):
        raise InputError("Git returned an invalid baseline identifier.")
    records = git_output(root, ["ls-tree", "-rz", "--full-tree", oid], deadline, limits)
    tracked = {}
    for record in filter(None, records.split(b"\0")):
        meta, _, raw = record.partition(b"\t")
        mode, kind, blob = meta.split()
        name = os.fsdecode(raw)
        if kind != b"blob" or mode == b"120000" or not is_python(name):
            continue
        if any(part.lower() in EXCLUDES for part in PurePosixPath(name).parts[:-1]):
            continue
        if not valid_relative(name) or not re.fullmatch(rb"[0-9a-f]{40,64}", blob):
            raise InputError("Git baseline contains an unsupported path or object.")
        tracked[name] = blob.decode("ascii")
    return tracked


def apply_git_scope(root, scope, tracked, deadline, limits):
    known_source = {}
    changed = {}
    same_path = 0
    deleted = set(tracked) - scope.files.keys()
    deleted_by_blob = {}
    for name in sorted(deleted):
        deleted_by_blob.setdefault(tracked[name], []).append(name)
    rename_candidates = {}
    for name in scope.files:
        if name in tracked:
            continue
        blob = scope.originals[name].data
        data = f"blob {len(blob)}\0".encode() + blob
        matches = [item for algorithm in ("sha1", "sha256")
                   for item in deleted_by_blob.get(hashlib.new(algorithm, data).hexdigest(), [])]
        if len(matches) == 1:
            rename_candidates[name] = matches[0]
    matches_by_origin = Counter(rename_candidates.values())
    exact_renames = {name: old for name, old in rename_candidates.items() if matches_by_origin[old] == 1}
    remaining_deletions = deleted - set(exact_renames.values())
    with TemporaryDirectory(prefix="codesentinel-diff-") as directory:
        snapshot = Path(directory)
        for name, source in scope.files.items():
            if name not in tracked:
                if name in exact_renames:
                    changed[name] = []
                    scope.unchanged[name] = [(1, len(source.splitlines()), 1)]
                    scope.baselines[name] = source
                elif remaining_deletions:
                    known_source[name] = source
                else:
                    changed[name] = [(1, len(source.splitlines()))]
                    scope.new_paths.add(name)
                continue
            try:
                blob = git_output(root, ["cat-file", "blob", tracked[name]], deadline, limits,
                                  max_bytes=limits.file_bytes)
                old, _ = decode_python(blob)
                if old == source:
                    same_path += 1
                    continue
                for alias, contents in (("baseline.py", old), ("working.py", source)):
                    (snapshot / alias).write_text(contents, encoding="utf-8", newline="\n")
                patch = git_output(snapshot, [
                    "diff", "--no-index", "--no-ext-diff", "--no-textconv", "--no-color",
                    "--unified=0", "--inter-hunk-context=0", "--text", "--", "baseline.py", "working.py",
                ], deadline, limits, allowed=(0, 1), max_bytes=limits.file_bytes * 3)
                hunks = HUNK.findall(patch)
                if not hunks:
                    raise InputError("Git did not return attributable change ranges.")
                changed[name], scope.unchanged[name] = line_ranges(hunks, len(source.splitlines()))
                scope.baselines[name] = old
            except (InputError, UnicodeError, LookupError, SyntaxError):
                scope.coverage.limitations.append("A Git baseline or change range could not be fully read.")
            known_source[name] = source
    for name in changed:
        known_source[name] = scope.files[name]
    scope.files = known_source
    scope.coverage.eligible -= same_path
    scope.coverage.bytes_analyzed = sum(len(source.encode()) for source in known_source.values())
    scope.coverage.lines_analyzed = sum(len(source.splitlines()) for source in known_source.values())
    scope.changed = changed
    scope.review_details.append(
        f"{same_path} unchanged paths excluded. {len(exact_renames)} exact-content renames identified. "
        f"{len(remaining_deletions)} baseline paths absent from readable working-tree scope."
    )
    scope.review_details.append(
        "New paths with a possible rename receive unknown attribution when exact content cannot establish a match. "
        "Changed-line overlap does not establish historical introduction."
    )


def line_ranges(hunks, line_count):
    changed, unchanged = [], []
    old_cursor = new_cursor = 1
    for old_start, old_count, new_start, new_count in hunks:
        old_size, new_size = int(old_count or 1), int(new_count or 1)
        old_first, new_first = int(old_start) + (old_size == 0), int(new_start) + (new_size == 0)
        if new_first - new_cursor != old_first - old_cursor or new_first < new_cursor:
            raise InputError("Git returned inconsistent hunk coordinates.")
        if new_first > new_cursor:
            unchanged.append((new_cursor, new_first - 1, old_cursor))
        if new_size:
            changed.append((new_first, new_first + new_size - 1))
        old_cursor, new_cursor = old_first + old_size, new_first + new_size
    if new_cursor <= line_count:
        unchanged.append((new_cursor, line_count, old_cursor))
    return changed, unchanged


def changed_paths(root: Path, base: str, deadline: float, limits: Limits) -> dict[str, list[tuple[int, int]]]:
    return local_scope(str(root), limits, deadline, diff=True, base=base).changed or {}


def local_scope(target: str, limits: Limits, deadline: float, *, diff=False, base="HEAD~1") -> Scope:
    path = Path(target).absolute()
    if not target or not path.exists() or is_link(path) or not (path.is_file() or path.is_dir()):
        raise InputError("Select an existing regular file or directory.")
    if path.is_file() and path.suffix.lower() == ".zip" and not diff:
        with path.open("rb") as handle:
            return from_zip(handle.read(limits.archive_bytes + 1), limits, deadline)
    scope = Scope()
    if diff and not path.is_dir():
        raise InputError("Git diff review requires a repository directory.")
    ignored = set()
    if diff:
        tracked = baseline_tree(path, base, deadline, limits)
        output = git_output(path, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard"],
                            deadline, limits)
        ignored = {os.fsdecode(item) for item in output.split(b"\0")} - tracked.keys()
    if path.is_file():
        candidates = [(path.name, path)]
    else:
        candidates = walk(path, scope, limits, deadline)
    for name, file in candidates:
        if time.monotonic() >= deadline:
            scope.coverage.limitations.append("Source ingestion exceeded the audit deadline.")
            break
        scope.coverage.discovered += 1
        if name in ignored:
            scope.skip(name, "Git ignored untracked path.")
            continue
        python = is_python(name)
        if not python and not is_manifest(file.name):
            scope.skip(name, "Unsupported file type.")
            continue
        try:
            relative = file.relative_to(path) if path.is_dir() else Path(name)
            linked = is_link(file) or (path.is_dir() and any(
                is_link(path / part) for part in relative.parents if part != Path(".")
            ))
            if not valid_relative(name) or linked or not file.is_file():
                scope.coverage.eligible += int(python)
                scope.skip(name, "Link, non-regular file, or unsupported path.", python)
                continue
            if file.stat().st_size > limits.file_bytes:
                scope.coverage.eligible += int(python)
                scope.skip(name, "Coverage resource limit exceeded.", python)
                continue
            with file.open("rb") as handle:
                ingest(scope, name, handle.read(limits.file_bytes + 1), limits)
        except OSError:
            scope.coverage.eligible += int(python)
            scope.skip(name, "Could not read input file.", python)
    if diff:
        apply_git_scope(path, scope, tracked, deadline, limits)
    return scope


def walk(root: Path, scope: Scope, limits: Limits, deadline: float):
    directories = [root]
    visited = 0
    while directories:
        directory = directories.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = []
                for entry in iterator:
                    visited += 1
                    if visited > limits.entries or time.monotonic() >= deadline:
                        scope.coverage.limitations.append("Repository traversal exceeded its resource budget.")
                        break
                    entries.append(entry)
            for entry in sorted(entries, key=lambda item: item.name):
                file = Path(entry.path)
                name = file.relative_to(root).as_posix()
                try:
                    if entry.name.lower() in EXCLUDES:
                        scope.skip(name, "Excluded directory.")
                    elif is_link(file):
                        scope.coverage.discovered += 1
                        scope.coverage.eligible += int(is_python(name))
                        scope.skip(name, "Symbolic link or reparse point.", True)
                    elif entry.is_dir(follow_symlinks=False):
                        directories.append(file)
                    else:
                        yield name, file
                except OSError:
                    scope.skip(name, "Could not inspect path.", True)
            if scope.coverage.limitations:
                return
        except OSError:
            scope.skip(directory.relative_to(root).as_posix(), "Could not list directory.", True)
