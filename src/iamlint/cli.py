"""Command line interface."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .models import Finding, Policy, Severity
from .parser import PolicyError, parse_policy
from .report import FORMATS
from .rules import CATALOG, RULES

log = logging.getLogger("iamlint")

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
MAX_BYTES = 2 * 1024 * 1024  # AWS managed policies are limited to 6 KB; this is generous.


def analyze(policy: Policy, ignore: frozenset[str] = frozenset()) -> list[Finding]:
    findings = [f for rule in RULES for f in rule(policy) if f.rule_id not in ignore]
    return sorted(findings, key=lambda f: (-f.severity, f.source, f.line, f.rule_id))


def _collect(paths: Sequence[str]) -> list[str]:
    files: list[str] = []
    for raw in paths:
        path = Path(raw)
        if raw != "-" and path.is_dir():
            found = sorted(p.as_posix() for p in path.rglob("*.json"))
            if not found:
                raise PolicyError(f"{raw}: directory contains no .json files")
            files += found
        else:
            files.append(raw)
    return files


def _read(name: str) -> str:
    if name == "-":
        return _read_stdin()
    path = Path(name)
    if path.stat().st_size > MAX_BYTES:
        raise PolicyError(f"{name}: larger than {MAX_BYTES} bytes")
    # utf-8-sig: PowerShell redirection writes a byte order mark.
    return path.read_text(encoding="utf-8-sig")


def _read_stdin() -> str:
    # Read bytes so that the result does not depend on the console code page.
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise PolicyError(f"-: larger than {MAX_BYTES} bytes")
    return data.decode("utf-8-sig") if isinstance(data, bytes) else data


def _print(text: str) -> None:
    # A redirected Windows console may be unable to encode characters found in a policy.
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iamlint",
        description="Find risky permissions in AWS IAM policy documents. Runs fully offline.",
    )
    parser.add_argument("paths", nargs="*", help="policy files, directories, or - for stdin")
    parser.add_argument("-f", "--format", choices=FORMATS, default="text")
    parser.add_argument("-o", "--output", help="write the report to a file")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=[s.name.lower() for s in Severity] + ["never"],
        help="exit 1 when a finding is at least this severe (default: high)",
    )
    parser.add_argument("--ignore", action="append", default=[], metavar="RULE_ID")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(format="iamlint: %(message)s", stream=sys.stderr)
    parser = _parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in CATALOG.values():
            print(f"{rule.rule_id:<9} {rule.title}")
        return EXIT_OK
    if not args.paths:
        parser.error("at least one path is required")

    ignore = frozenset(r.upper() for r in args.ignore)
    if unknown := ignore - CATALOG.keys():
        parser.error(f"unknown rule id(s): {', '.join(sorted(unknown))}")

    findings: list[Finding] = []
    unread = 0
    try:
        files = _collect(args.paths)
    except PolicyError as error:
        log.error("%s", error)
        return EXIT_ERROR

    for name in files:
        try:
            findings += analyze(parse_policy(_read(name), name), ignore)
        except (PolicyError, OSError, UnicodeDecodeError) as error:
            log.error("%s", error)
            unread += 1

    findings.sort(key=lambda f: (-f.severity, f.source, f.line, f.rule_id))
    if unread and args.format == "sarif":
        log.error("no SARIF report written: %d input(s) could not be analysed", unread)
        return EXIT_ERROR
    report = FORMATS[args.format](findings, unread)
    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        except OSError as error:
            log.error("cannot write report: %s", error)
            return EXIT_ERROR
    else:
        _print(report)

    # An unreadable file must never look like a clean result.
    if unread:
        return EXIT_ERROR
    if args.fail_on != "never":
        threshold = Severity.parse(args.fail_on)
        if any(f.severity >= threshold for f in findings):
            return EXIT_FINDINGS
    return EXIT_OK
