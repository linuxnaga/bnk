"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__, report
from .checks import CHECKS, run_all
from .loader import load
from .logrules import RULES
from .model import SEVERITIES, parse_time

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bnk-qkview", description="Review an extracted BIG-IP Next for Kubernetes qkview. Works offline.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="run every check and report what is wrong",
                       description="Exit code: 0 when nothing reaches --fail-on, 1 when something does, 2 for bad usage.")
    a.add_argument("path", help="folder that the qkview was extracted into")
    a.add_argument("-f", "--format", choices=("text", "markdown", "json"), default="text")
    a.add_argument("-o", "--output", help="write the report to this file")
    a.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this")
    a.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="critical",
                   help="lowest severity that makes the exit code 1 (default: critical)")
    a.add_argument("--now", metavar="TIME", help="judge expiry dates at this ISO time instead of the bundle's own")
    a.add_argument("-v", "--verbose", action="store_true", help="also list the checks that passed")

    i = sub.add_parser("inventory", help="show how each file in the qkview was understood")
    i.add_argument("path", help="folder that the qkview was extracted into")
    sub.add_parser("checks", help="list every check and log signature")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return _run(parser, args)
    except BrokenPipeError:  # for example, piped into head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_OK


def _run(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "checks":
        for c in CHECKS:
            print(f"{c.id:8} {c.title}")
        for r in RULES:
            print(f"{r.id:8} log: {r.title} ({r.severity})")
        return EXIT_OK

    if os.path.isfile(args.path):
        parser.error(f"{args.path} is a file. Extract it first: mkdir qk && tar -xzf {args.path} -C qk")
    if not os.path.isdir(args.path):
        parser.error(f"{args.path} is not a folder")
    now = None
    if args.command == "analyze" and args.now:
        now = parse_time(args.now) or parse_time(args.now + "T00:00:00Z")
        if now is None:
            parser.error("--now needs an ISO time such as 2026-01-31T12:00:00Z")

    bundle = load(args.path)
    if not bundle.files:
        parser.error(f"{args.path} holds no files")
    if args.command == "inventory":
        sys.stdout.write(report.inventory(bundle))
        return EXIT_OK

    bundle.now = now
    findings, results = run_all(bundle)
    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    shown = [f for f in findings if SEVERITIES.index(f.severity) <= SEVERITIES.index(args.min_severity)]
    if args.format == "json":
        text = report.as_json(bundle, shown, results) + "\n"
    elif args.format == "markdown":
        text = report.as_markdown(bundle, shown, results)
    else:
        color = not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = report.as_text(bundle, shown, results, color, args.verbose)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            parser.error(f"cannot write {args.output}: {exc.strerror}")
    else:
        sys.stdout.write(text)

    if args.fail_on == "never":
        return EXIT_OK
    limit = SEVERITIES.index(args.fail_on)
    return EXIT_FINDINGS if any(SEVERITIES.index(f.severity) <= limit for f in findings) else EXIT_OK
