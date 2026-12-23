"""Core scanning logic.

The scanner walks a repository, reads text files, and reports findings
grouped by severity. It only uses the standard library so it can run in
any CI environment with Python 3.11 or newer.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

ERROR = "error"
WARNING = "warning"

DEFAULT_EXCLUDE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "target",
    "vendor",
}

# Binary or generated files that should never be scanned as text.
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".xz", ".bz2", ".7z", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".mp3", ".mp4", ".mov", ".wav", ".so", ".dll",
    ".dylib", ".exe", ".class", ".jar", ".pyc", ".db", ".sqlite",
}

MAX_TEXT_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024

# Operating-system metadata that should never be committed. The macOS
# entries (.DS_Store, AppleDouble ._* sidecars) are the common case for
# projects developed or released from a Mac.
OS_JUNK_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    pattern: re.Pattern
    message: str
    suffixes: frozenset | None = None  # None means every text file


def _rules() -> list[Rule]:
    return [
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
            "Possible API key committed to the repository",
        ),
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
            "Possible GitHub token committed to the repository",
        ),
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
            "Possible GitHub fine-grained token committed to the repository",
        ),
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            "Possible AWS access key id committed to the repository",
        ),
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
            "Private key material committed to the repository",
        ),
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{24,}"),
            "Possible bearer-token credential committed to the repository",
        ),
        Rule(
            "hardcoded-secret", ERROR,
            re.compile(
                r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token)"
                r"\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"
            ),
            "Possible hardcoded credential assignment",
        ),
        Rule(
            "debug-statement", ERROR,
            re.compile(r"\bconsole\.(?:log|debug|trace)\s*\("),
            "Debug logging left in shipped source",
            frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"}),
        ),
        Rule(
            "debug-statement", ERROR,
            re.compile(r"\bdebugger\s*;"),
            "Debugger statement left in shipped source",
            frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"}),
        ),
        Rule(
            "debug-statement", ERROR,
            re.compile(r"\b(?:pdb\.set_trace|breakpoint)\s*\("),
            "Debugger breakpoint left in shipped source",
            frozenset({".py"}),
        ),
        Rule(
            "merge-conflict", ERROR,
            re.compile(r"^(?:<{7}|={7}|>{7})(?:\s|$)"),
            "Unresolved merge conflict marker",
        ),
        Rule(
            "unfinished-work", WARNING,
            # Built from pieces so this file does not flag itself.
            re.compile(r"\b(?:" + "TO" + r"DO|FIX" + r"ME|" + "X" * 3 + r"|HA" + r"CK)\b"),
            "Unfinished-work marker still present at release time",
        ),
    ]


RULES = _rules()


def _git_tracked_files(root: Path) -> list[Path] | None:
    """Return tracked plus untracked-but-not-ignored files, if root is a repo."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files",
             "--cached", "--others", "--exclude-standard", "-z"],
            capture_output=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    names = proc.stdout.decode("utf-8", "surrogateescape").split("\0")
    return [root / name for name in names if name]


def _walk_files(root: Path, exclude_dirs: set[str]) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs]
        for name in filenames:
            found.append(Path(dirpath) / name)
    return found


def collect_files(root: Path, exclude_dirs: set[str] | None = None) -> list[Path]:
    excludes = DEFAULT_EXCLUDE_DIRS | (exclude_dirs or set())
    tracked = _git_tracked_files(root)
    if tracked is not None:
        return [p for p in tracked
                if not any(part in excludes for part in p.relative_to(root).parts[:-1])]
    return _walk_files(root, excludes)


def _is_ignored(rel: str, ignore_globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(rel, glob.rstrip("/") + "/*")
               for glob in ignore_globs)


def scan(
    root: str | Path,
    *,
    ignore_globs: list[str] | None = None,
    allowlist: list[str] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    disabled_rules: set[str] | None = None,
) -> list[Finding]:
    root = Path(root).resolve()
    ignore_globs = ignore_globs or []
    allow = [re.compile(p) for p in (allowlist or [])]
    disabled = disabled_rules or set()
    findings: list[Finding] = []

    files = [p for p in sorted(collect_files(root))
             if p.is_file() and not p.is_symlink()]

    # Paths that differ only by letter case, or only by Unicode
    # normalization form, collide on case-insensitive filesystems such
    # as the default APFS setup on macOS: one file silently shadows the
    # other on checkout. Flag every path in a colliding group.
    if "path-collision" not in disabled:
        groups: dict[str, list[str]] = {}
        for path in files:
            rel = path.relative_to(root).as_posix()
            if _is_ignored(rel, ignore_globs):
                continue
            key = unicodedata.normalize("NFC", rel).casefold()
            groups.setdefault(key, []).append(rel)
        for rels in groups.values():
            if len(rels) > 1:
                for rel in rels:
                    findings.append(Finding(
                        rel, 0, "path-collision", ERROR,
                        "Path collides with another path on "
                        "case-insensitive filesystems (default APFS on "
                        "macOS): " + ", ".join(sorted(rels)),
                    ))

    for path in files:
        rel = path.relative_to(root).as_posix()
        if _is_ignored(rel, ignore_globs):
            continue

        if (path.name in OS_JUNK_NAMES or path.name.startswith("._")) \
                and "os-junk" not in disabled:
            findings.append(Finding(
                rel, 0, "os-junk", WARNING,
                "Operating-system metadata file committed to the "
                "repository",
            ))
            continue

        name = path.name
        if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
            if "env-file" not in disabled:
                findings.append(Finding(
                    rel, 0, "env-file", ERROR,
                    "Environment file committed; keep secrets out of the repository",
                ))
            continue

        size = path.stat().st_size
        if size > max_file_bytes and "large-file" not in disabled:
            findings.append(Finding(
                rel, 0, "large-file", WARNING,
                f"File is {size // (1024 * 1024)} MiB; "
                "large blobs bloat every clone",
            ))

        if path.suffix.lower() in BINARY_SUFFIXES or size > MAX_TEXT_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        suffix = path.suffix.lower()
        active = [r for r in RULES
                  if r.name not in disabled
                  and (r.suffixes is None or suffix in r.suffixes)]
        for lineno, line in enumerate(text.splitlines(), start=1):
            if any(p.search(line) for p in allow):
                continue
            for rule in active:
                if rule.pattern.search(line):
                    findings.append(Finding(
                        rel, lineno, rule.name, rule.severity, rule.message,
                    ))
    return findings
