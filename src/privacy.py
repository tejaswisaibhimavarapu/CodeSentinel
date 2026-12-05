"""Credential detection and an audit-local output boundary."""
import bisect
import re
from dataclasses import dataclass

MASK = "[REDACTED]"
PATTERNS = (
    ("private key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        r"(?:[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z))?"
    )),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("JWT or bearer token", re.compile(
        r"(?i)\b(?:bearer\s+)?eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    )),
    ("database connection credentials", re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql)://[^/\s'\"@]+:[^/\s'\"@]+@"
    )),
    ("hardcoded secret", re.compile(
        r"""(?i)\b(?:[\w-]*[_-])?(?:api[_-]?key|secrets?|token|password|passwd|passphrase|pwd)"""
        r"""\b['"]?\s*[:=]\s*(['"])(?P<value>[^'"\r\n]{4,})\1"""
    )),
)
PLACEHOLDER = re.compile(r"(?i)(?:changeme|your[_-].*|example|placeholder|dummy|<[^>]+>|\[REDACTED\])\Z")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x0d\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class SecretMatch:
    title: str
    line: int
    column: int
    start: int
    end: int
    fragments: tuple[str, ...]


def detect(source: str) -> list[SecretMatch]:
    starts = [-1, *(m.start() for m in re.finditer("\n", source))]
    matches: list[SecretMatch] = []
    for title, pattern in PATTERNS:
        for match in pattern.finditer(source):
            start, end = match.span("value" if "value" in pattern.groupindex else 0)
            value = source[start:end]
            if title == "hardcoded secret" and PLACEHOLDER.fullmatch(value):
                continue
            line = bisect.bisect_left(starts, start)
            column = start - starts[line - 1]
            fragments = tuple(piece.strip() for piece in value.splitlines() if piece.strip())
            if title == "database connection credentials":
                fragments += (value.rsplit("@", 1)[0].split("://", 1)[1].split(":", 1)[1],)
            if title == "JWT or bearer token":
                fragments += (value.split()[-1],)
            matches.append(SecretMatch(title, line, column, start, end, fragments))
    nonoverlapping = []
    for item in sorted(matches, key=lambda item: (item.start, -item.end)):
        if not nonoverlapping or item.start >= nonoverlapping[-1].end:
            nonoverlapping.append(item)
    return nonoverlapping


class Redactor:
    def __init__(self, named_sources=(), *, max_fragments: int = 1000):
        fragments = {part for name, source in named_sources for text in (name, source)
                     for match in detect(text) for part in match.fragments}
        self.restricted = len(fragments) > max_fragments
        self._pattern = re.compile("|".join(map(re.escape, sorted(fragments, key=lambda s: (-len(s), s))))) \
            if fragments and not self.restricted else None

    def __call__(self, text: str) -> str:
        if self.restricted:
            return MASK if text else ""
        for match in reversed(detect(text)):
            original = text[match.start:match.end]
            text = text[:match.start] + MASK + "\n" * original.count("\n") + text[match.end:]
        text = self._pattern.sub(MASK, text) if self._pattern else text
        return CONTROL.sub("", text)

    def payload(self, value):
        if isinstance(value, str):
            return self(value)
        if isinstance(value, dict):
            return {key: self.payload(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.payload(item) for item in value]
        return value
