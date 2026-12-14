"""Command line interface for shipready-check."""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

from . import __version__
from .scanner import ERROR, WARNING, scan

CONFIG_NAME = "shipready.toml"


def load_config(root: Path) -> dict:
    path = root / CONFIG_NAME
    if not path.is_file():
        return {}
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    section = data.get("shipready", data)
    return section if isinstance(section, dict) else {}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shipready-check",
        description="Pre-release gate: fail the build on leaked secrets, "
                    "debug statements, committed .env files and merge "
                    "conflict markers before they reach a public repository.",
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="repository directory to scan (default: .)")
    parser.add_argument("--json", action="store_true",
                        help="print findings as JSON")
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as failures too")
    parser.add_argument("--max-file-mib", type=float, default=None,
                        help="warn about files larger than this many MiB")
    parser.add_argument("--disable", action="append", default=[],
                        metavar="RULE",
                        help="disable a rule by name; repeatable")
    parser.add_argument("--version", action="version",
                        version=f"shipready-check {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"shipready-check: not a directory: {root}", file=sys.stderr)
        return 2

    config = load_config(root)
    max_mib = args.max_file_mib
    if max_mib is None:
        max_mib = float(config.get("max_file_mib", 5))

    findings = scan(
        root,
        ignore_globs=list(config.get("ignore", [])),
        allowlist=list(config.get("allowlist", [])),
        max_file_bytes=int(max_mib * 1024 * 1024),
        disabled_rules=set(config.get("disable", [])) | set(args.disable),
    )

    errors = [f for f in findings if f.severity == ERROR]
    warnings = [f for f in findings if f.severity == WARNING]

    if args.json:
        print(json.dumps({
            "ok": not errors and not (args.strict and warnings),
            "errors": len(errors),
            "warnings": len(warnings),
            "findings": [f.to_dict() for f in findings],
        }, indent=2))
    else:
        for f in findings:
            where = f"{f.path}:{f.line}" if f.line else f.path
            print(f"{f.severity.upper():7} {where} [{f.rule}] {f.message}")
        if findings:
            print(f"\n{len(errors)} error(s), {len(warnings)} warning(s)")
        else:
            print("shipready-check: clean, safe to ship.")

    if errors or (args.strict and warnings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
