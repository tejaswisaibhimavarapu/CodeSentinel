"""Build a repeatable public source ZIP and verify every member against the workspace."""
import argparse
import hashlib
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FILES = {".env.example", ".gitignore", "README.md", "PROJECT_COMPLETION_REPORT.md",
         "requirements.txt", "requirements-dev.txt", "requirements-optional.txt", "constraints.txt",
         ".streamlit/config.toml", ".github/workflows/audit.yml", "docs/audit-overview.png",
         "docs/patch-verification.png"}
DIRS = {"src": {".py"}, "tests": {".py"}, "scripts": {".py"},
        "examples": {".py", ".txt"}}
DEST = ROOT / "codesentinel-public-release.zip"


def workspace_files():
    members = {ROOT / filename for filename in FILES}
    for directory, suffixes in DIRS.items():
        members.update(path for path in (ROOT / directory).rglob("*") if path.suffix in suffixes and path.is_file())
    for path in members:
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(ROOT):
            raise ValueError(f"Missing or unsafe release member: {path.relative_to(ROOT)}")
    return sorted(members)


def verify(path, members):
    with zipfile.ZipFile(path) as archive:
        names = [member.relative_to(ROOT).as_posix() for member in members]
        if sorted(archive.namelist()) != sorted(names) or archive.testzip() is not None:
            raise ValueError("ZIP member list or CRC verification failed.")
        for name, member in zip(names, members):
            if hashlib.sha256(archive.read(name)).digest() != hashlib.sha256(member.read_bytes()).digest():
                raise ValueError(f"ZIP content differs from the workspace: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Compare the existing archive against the workspace")
    args = parser.parse_args()
    members = workspace_files()
    if not args.verify:
        with zipfile.ZipFile(DEST, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for member in members:
                name = member.relative_to(ROOT).as_posix()
                archive.writestr(zipfile.ZipInfo(name), member.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    verify(DEST, members)
    print(f"{DEST.name}: verified {len(members)} members; SHA-256 {hashlib.sha256(DEST.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
