"""Generate and replay the supported single-hunk unified diff over source bytes."""
import codecs
import difflib
import re
from pathlib import Path
from tempfile import TemporaryDirectory

HUNK = re.compile(rb"@@ -([1-9]\d*)(?:,(\d+))? \+([1-9]\d*)(?:,(\d+))? @@\n")
NO_EOF = b"\\ No newline at end of file\n"


def source_lines(data):
    # Split exactly as Git does. CR in CRLF belongs to the content of a diff line.
    lines = data.split(b"\n")
    return [line + b"\n" for line in lines[:-1]] + ([lines[-1]] if lines[-1] else [])


def replace_source_line(source, number, replacement):
    data, encoding = source.data, source.encoding
    if b"\r" in data.replace(b"\r\n", b""):
        raise ValueError("Standalone CR line endings are unsupported for patch export.")
    lines = source_lines(data)
    old = lines[number - 1]
    suffix = b"\r\n" if old.endswith(b"\r\n") else b"\n" if old.endswith(b"\n") else b""
    if encoding == "utf-8-sig":
        prefix = codecs.BOM_UTF8 if old.startswith(codecs.BOM_UTF8) and number == 1 else b""
        encoded = prefix + replacement.encode("utf-8")
    else:
        encoded = replacement.encode(encoding)
    lines[number - 1] = encoded + suffix
    return b"".join(lines)


def export_diff(path, original, candidate):
    old = f"a/{path}\t".encode("utf-8")
    new = f"b/{path}\t".encode("utf-8")
    rows = difflib.diff_bytes(difflib.unified_diff, source_lines(original), source_lines(candidate),
                              fromfile=old, tofile=new)
    return b"".join(row if row.endswith(b"\n") else row + b"\n" + NO_EOF for row in rows)


def apply_single_hunk(original, patch):
    """Replay the exported format without reading target paths or configuration."""
    old_header, new_header, header, *rows = source_lines(patch)
    if not old_header.startswith(b"--- a/") or not new_header.startswith(b"+++ b/"):
        raise ValueError("Invalid patch paths.")
    hunk = HUNK.fullmatch(header)
    if not hunk or hunk[1] != hunk[3]:
        raise ValueError("Patch must contain a single replacement hunk.")
    start = int(hunk[1]) - 1
    old_count, new_count = int(hunk[2] or 1), int(hunk[4] or 1)
    before, after = [], []
    for index, row in enumerate(rows):
        if row == NO_EOF:
            if not index or rows[index - 1] == NO_EOF:
                raise ValueError("Unexpected end-of-file marker.")
            continue
        if row[:1] not in (b" ", b"-", b"+"):
            raise ValueError("Invalid patch row.")
        body = row[1:]
        if index + 1 < len(rows) and rows[index + 1] == NO_EOF:
            body = body.removesuffix(b"\n")
        if row[:1] != b"+":
            before.append(body)
        if row[:1] != b"-":
            after.append(body)
    lines = source_lines(original)
    if old_count != len(before) or new_count != len(after) or lines[start:start + old_count] != before:
        raise ValueError("Patch context does not match the original source bytes.")
    return b"".join([*lines[:start], *after, *lines[start + old_count:]])


def verify_export(original, candidate, patch):
    with TemporaryDirectory(prefix="codesentinel-patch-") as folder:
        source = Path(folder) / "source.py"
        source.write_bytes(original)
        result = apply_single_hunk(source.read_bytes(), patch)
        source.write_bytes(result)
        return source.read_bytes() == candidate
