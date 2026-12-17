"""Command-line interface for fstab-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .core import AuditResult, FstabAuditError, audit_target, audit_text
from .report import render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fstab-audit",
        description="Audit fstab mount entries offline for risky options and missing hardening.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="path",
        help="fstab file, directory, or - for stdin (default: /etc/fstab)",
    )
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 2 when the audit has findings",
    )
    return parser


def _collect_files(paths: Sequence[str]) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found = [
                item
                for item in sorted(path.rglob("*"))
                if item.is_file()
                and not item.is_symlink()
                and not any(part.startswith(".") for part in item.relative_to(path).parts)
            ]
            if not found:
                errors.append(f"error: directory {raw} contains no files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def _audit_input(label: str, path: Path | None) -> tuple[AuditResult | None, str | None]:
    if path is not None:
        try:
            return audit_target(label), None
        except FstabAuditError as exc:
            return None, f"error: {exc}"
    buffer = getattr(sys.stdin, "buffer", None)
    try:
        if buffer is None:
            text: str = sys.stdin.read()
        else:
            data: bytes = buffer.read()
            text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, "error: stdin is not valid UTF-8 text"
    except OSError as exc:
        return None, f"error: cannot read stdin: {exc}"
    return audit_text(text, "stdin"), None


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    paths = list(args.paths) if args.paths else ["/etc/fstab"]
    inputs, errors = _collect_files(paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)
    results: list[tuple[str, AuditResult]] = []
    for label, path in inputs:
        result, error = _audit_input(label, path)
        if error is not None:
            print(error, file=sys.stderr)
            had_error = True
            continue
        assert result is not None
        results.append((label, result))

    single = len(paths) == 1 and (paths[0] == "-" or Path(paths[0]).is_file())
    total = sum(len(result.findings) for _, result in results)
    if args.json:
        if single and len(results) == 1:
            print(json.dumps(report_to_dict(results[0][1]), indent=2))
        else:
            counts = {"high": 0, "medium": 0, "low": 0}
            for _, result in results:
                for finding in result.findings:
                    counts[finding.severity] += 1
            payload = {
                "file_count": len(results),
                "summary": {
                    "entries": sum(len(r.entries) for _, r in results),
                    "findings": total,
                    **counts,
                },
                "files": [{"file": label, **report_to_dict(result)} for label, result in results],
            }
            print(json.dumps(payload, indent=2))
    elif single and len(results) == 1:
        print(render_text(results[0][1]))
    else:
        for index, (label, result) in enumerate(results):
            if index:
                print()
            print(f"== {label}")
            print(render_text(result))
        counts = {"high": 0, "medium": 0, "low": 0}
        for _, result in results:
            for finding in result.findings:
                counts[finding.severity] += 1
        print()
        print(
            f"total findings: {total} "
            f"(high={counts['high']}, medium={counts['medium']}, low={counts['low']})"
        )

    if had_error:
        return 1
    if args.strict and total > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
