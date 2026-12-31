#!/usr/bin/env python3
"""repo-shield: check a folder before it becomes public, or install the shield in it.

Usage:
  python shield.py check [PATH] [--denylist FILE] [--history]
  python shield.py init  [PATH] --ref COMMIT_SHA [--version TAG]

Standard library only. Findings show the file, line and rule, never the matched text.
Exit codes: 0 clean, 1 findings, 2 usage or environment error.
"""
from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
from pathlib import Path

SELF_REPO = "ilkimaydar/repo-shield"
MAX_BYTES = 20 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

# Files that should not be in a public repository, whatever they contain.
SENSITIVE_FILES = [
    ".env", ".env.*", "*.env", ".envrc", ".htpasswd", "*.p8", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.kdbx", ".netrc", ".pypirc", ".npmrc",
    ".git-credentials", "credentials.json", "client_secret*.json", "service-account*.json",
    "*.sqlite", "*.sqlite3", "*.tfstate", "*.tfstate.*", "*.ppk",
]
ALLOWED_FILES = [".env.example", ".env.sample", ".env.template"]

RULES = [
    ("private-key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    ("huggingface-token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("openai-key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}"),
    ("aws-access-key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    ("google-api-key", r"\bAIza[A-Za-z0-9_-]{35}"),
    ("slack-token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    ("stripe-key", r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    ("password-in-url", r"\b[a-z][a-z0-9+.-]{0,30}://[^\s/:@\"'<>${}]*:[^\s/@\"'<>${}]{3,}@"),
    ("private-drive-link", r"https?://(?:drive|docs)\.google\.com/[^\s\"'<>)]*[A-Za-z0-9_-]{25,}"),
    ("local-user-path", r"(?:\b[A-Za-z]:\\{1,2}Users\\{1,2}|/Users/)(?!Public\b|Shared\b|<|\$|%)[A-Za-z0-9._-]+"),
]
COMPILED = [(name, re.compile(rx)) for name, rx in RULES]
TEMPLATES = {
    "shield.yml": ".github/workflows/shield.yml",
    "dependabot.yml": ".github/dependabot.yml",
    "SECURITY.md": "SECURITY.md",
    "gitignore": ".gitignore",
}
IGNORE_MARK = "repo-shield: ignore"


def is_sensitive(name: str) -> bool:
    low = name.lower()
    if low in ALLOWED_FILES:
        return False
    return any(fnmatch.fnmatchcase(low, pat) for pat in SENSITIVE_FILES)


def load_denylist(path: str | None) -> list[re.Pattern[str]]:
    """Private words, one per line, from a file or the SHIELD_DENYLIST variable."""
    text = Path(path).read_text(encoding="utf-8-sig") if path else os.environ.get("SHIELD_DENYLIST", "")
    words = [w.strip() for w in text.splitlines()]
    words = [w for w in words if w and not w.startswith("#")]
    return [re.compile(r"(?<!\w)" + re.escape(w) + r"(?!\w)", re.IGNORECASE) for w in words]


def scan_line(line: str, deny: list[re.Pattern[str]]) -> list[str]:
    hits = [name for name, rx in COMPILED if rx.search(line)]
    if hits and IGNORE_MARK in line:
        hits = []
    # The ignore mark never hides a private word.
    if any(rx.search(line) for rx in deny):
        hits.append("denylist-word")
    return hits


def git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)


def list_files(root: Path) -> list[Path]:
    """Files git would publish: tracked plus untracked and not ignored. All files if no git repo."""
    res = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if res.returncode == 0:
        names = sorted({os.fsdecode(n) for n in res.stdout.split(b"\0") if n})
        return [root / n for n in names]
    out = []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        out += [Path(base) / f for f in sorted(files)]
    return out


def scan_tree(root: Path, deny: list[re.Pattern[str]]) -> tuple[list[str], list[str], int]:
    findings, skipped, count = [], [], 0
    for path in list_files(root):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            if not path.resolve().is_relative_to(root):
                findings.append(f"{rel}: symlink-outside-repo")
            continue
        if not path.is_file():
            continue
        count += 1
        if is_sensitive(path.name):
            findings.append(f"{rel}: sensitive-file")
        if any(rx.search(rel) for rx in deny):
            findings.append(f"{rel}: denylist-word in file name")
        if path.stat().st_size > MAX_BYTES:
            skipped.append(f"{rel}: over {MAX_BYTES // 1024 // 1024} MB")
            continue
        data = path.read_bytes()
        encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
        if encoding == "utf-8" and b"\0" in data[:8192]:
            skipped.append(f"{rel}: binary")
            continue
        for number, line in enumerate(data.decode(encoding, "replace").splitlines(), 1):
            findings += [f"{rel}:{number}: {hit}" for hit in scan_line(line, deny)]
    return findings, skipped, count


def scan_history(root: Path, deny: list[re.Pattern[str]]) -> list[str]:
    """Added lines, file names and commit messages of every commit on every ref."""
    if git(root, "rev-parse", "--git-dir").returncode != 0:
        raise RuntimeError("--history needs a git repository")
    if git(root, "rev-parse", "--is-shallow-repository").stdout.strip() == b"true":
        raise RuntimeError("--history needs a full clone; this one is shallow")
    cmd = ["git", "-C", str(root), "-c", "core.quotePath=false", "-c", "log.showRoot=true",
           "log", "--all", "-m", "-p", "--text", "--src-prefix=a/", "--dst-prefix=b/",
           "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=0",
           "--format=%x01%h%n%B%x02"]
    found: dict[str, None] = {}
    commit, name, in_message, in_header = "", "", False, False
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.startswith("\x01"):
                commit, in_message, name = line[1:], True, "commit message"
                continue
            if in_message:
                in_message = "\x02" not in line
                text = line.replace("\x02", "")
            elif line.startswith("diff --git "):
                in_header = True
                continue
            elif in_header:
                if line.startswith("@@"):
                    in_header = False
                elif line.startswith(("+++ b/", '+++ "b/')):
                    name = line[4:].strip('"\t')[2:]
                    if is_sensitive(name.rsplit("/", 1)[-1]):
                        found[f"{commit} {name}: sensitive-file"] = None
                    if any(rx.search(name) for rx in deny):
                        found[f"{commit} {name}: denylist-word in file name"] = None
                continue
            elif line.startswith("+"):
                text = line[1:]
            else:
                continue
            for hit in scan_line(text, deny):
                found[f"{commit} {name}: {hit}"] = None
    if proc.returncode != 0:
        raise RuntimeError("git log failed; history was not fully scanned")
    return list(found)


def check(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a folder", file=sys.stderr)
        return 2
    try:
        deny = load_denylist(args.denylist)
        findings, skipped, count = scan_tree(root, deny)
        old = scan_history(root, deny) if args.history else []
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not count and any(p.name != ".git" for p in root.iterdir()):
        print("error: no files were checked; is this folder ignored by git?", file=sys.stderr)
        return 2
    for item in findings:
        print(f"FOUND   {item}")
    for item in old:
        print(f"HISTORY {item}")
    for item in skipped:
        print(f"SKIPPED {item}")
    total = len(findings) + len(old)
    print(f"{count} files checked, {len(skipped)} not read, {len(deny)} private words, {total} findings")
    return 1 if total else 0


def init(args: argparse.Namespace) -> int:
    if not re.fullmatch(r"[0-9a-f]{40}", args.ref):
        print("error: --ref must be a full 40-character commit SHA", file=sys.stderr)
        return 2
    root = Path(args.path).resolve()
    source = Path(__file__).resolve().parent / "templates"
    if not root.is_dir() or not source.is_dir():
        print("error: target folder or templates folder is missing", file=sys.stderr)
        return 2
    for name, rel in TEMPLATES.items():
        src, dest = source / name, root / rel
        if dest.exists() or dest.is_symlink():
            print(f"kept    {rel} (already there)")
            continue
        text = src.read_text(encoding="utf-8")
        text = text.replace("__SHIELD_SHA__", args.ref).replace("__SHIELD_VERSION__", args.version)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8", newline="\n")
        print(f"created {rel}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a folder before it becomes public.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check", help="scan files for secrets and private data")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--denylist", help="file with private words, one per line; keep it out of the repo")
    p.add_argument("--history", action="store_true", help="also scan every past commit")
    p.set_defaults(func=check)
    p = sub.add_parser("init", help="add the shield files to a project")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--ref", required=True, help="commit SHA of repo-shield to pin")
    p.add_argument("--version", default="main", help="version label for the comment")
    p.set_defaults(func=init)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")  # file names a Windows console cannot show
    sys.exit(main())
