"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional

import yaml

from . import __version__, causes, html, knownissues, redact, releases, report, timeline
from .checks import CHECKS, run_all
from .loader import load
from .logrules import RULES
from .model import SEVERITIES, Bundle, CheckResult, Finding, Moment, parse_time

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bnk-qkview", description="Review a BIG-IP Next for Kubernetes qkview. Works offline.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="run every check and report what is wrong",
                       description="Exit code: 0 when nothing reaches --fail-on, 1 when something does, 2 for bad usage.")
    a.add_argument("path", help="the qkview archive, or the folder it was extracted into")
    a.add_argument("-f", "--format", choices=("text", "markdown", "json", "html"), default="text")
    a.add_argument("-o", "--output", help="write the report to this file")
    a.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this")
    a.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="critical",
                   help="lowest severity that makes the exit code 1 (default: critical)")
    a.add_argument("--now", metavar="TIME", help="judge expiry dates at this ISO time instead of the bundle's own")
    a.add_argument("-v", "--verbose", action="store_true", help="show linked findings in full, and the checks that passed")
    a.add_argument("--flat", action="store_true", help="list every finding by itself, without linking causes")

    a.add_argument("--release", metavar="X.Y.Z", help="the BNK release, when the qkview does not say")
    a.add_argument("--mode", choices=("auto", "host", "dpu"), default="auto",
                   help="where TMM runs. The default is to find out from the qkview")
    a.add_argument("--manifest", metavar="FILE", help="F5 release manifest (bigip-k8s-manifest-*.yaml) to compare images with")

    t = sub.add_parser("timeline", help="show events, restarts, changes and log errors in time order")
    t.add_argument("path", help="the qkview archive, or the folder it was extracted into")
    t.add_argument("-f", "--format", choices=("text", "markdown", "json"), default="text")
    t.add_argument("-o", "--output", help="write the timeline to this file")
    t.add_argument("--since", metavar="TIME", help="leave out anything before this ISO time")
    t.add_argument("--until", metavar="TIME", help="leave out anything after this ISO time")
    t.add_argument("--problems", action="store_true", help="show only problems, without changes and routine events")

    for command in (a, t):
        command.add_argument("--redact", action=argparse.BooleanOptionalAction, default=None,
                             help="replace names and addresses by labels (default: only for html)")
        command.add_argument("--redact-key", metavar="FILE", help="save what each label stands for. Keep this file private")

    i = sub.add_parser("inventory", help="show how each file in the qkview was understood")
    i.add_argument("path", help="the qkview archive, or the folder it was extracted into")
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


def _color(args: argparse.Namespace) -> bool:
    return not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _write(parser: argparse.ArgumentParser, args: argparse.Namespace, text: str) -> None:
    if not args.output:
        sys.stdout.write(text)
        return
    try:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        parser.error(f"cannot write {args.output}: {exc.strerror}")


def _options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Dict[str, Any]:
    """Read --release and --manifest before the qkview, so that a mistake shows at once."""
    out: Dict[str, Any] = {}
    if args.release:
        out["release"] = releases.parse(args.release)
        if out["release"] is None:
            parser.error("--release needs a version such as 2.4.3")
    if args.manifest:
        try:
            with open(args.manifest, encoding="utf-8") as fh:
                out["manifest"] = yaml.safe_load(fh)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            parser.error(f"cannot read {args.manifest}: {exc}")
        if not isinstance(out["manifest"], dict) or not isinstance(out["manifest"].get("releases"), list):
            parser.error(f"{args.manifest} is not an F5 release manifest: it has no list of releases")
    return out


def _redact(parser: argparse.ArgumentParser, args: argparse.Namespace, bundle: Bundle, findings: List[Finding],
            results: List[CheckResult], moments: List[Moment]) -> bool:
    wanted = args.format == "html" if args.redact is None else args.redact
    if not wanted:
        if args.redact_key:
            parser.error("--redact-key needs --redact")
        return False
    redactor = redact.apply(bundle, findings, results, moments)
    if args.redact_key:
        try:
            with open(os.open(args.redact_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
                json.dump(redactor.key, fh, indent=2)
        except OSError as exc:
            parser.error(f"cannot write {args.redact_key}: {exc.strerror}")
    return True


def _timeline(parser: argparse.ArgumentParser, args: argparse.Namespace, bundle: Bundle, moments: List[Moment],
              times: Dict[str, datetime]) -> int:
    since, until = times.get("since"), times.get("until")
    shown = [m for m in moments if (not args.problems or m.problem)
             and (since is None or m.when >= since) and (until is None or m.when <= until)]
    _redact(parser, args, bundle, [], [], moments)
    if args.format == "json":
        text = report.timeline_json(shown)
    elif args.format == "markdown":
        text = report.timeline_markdown(shown)
    else:
        text = report.timeline_text(bundle, shown, len(moments) - len(shown), timeline.undated(bundle), _color(args))
    _write(parser, args, text)
    return EXIT_OK


def _run(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "checks":
        for c in CHECKS:
            print(f"{c.id:8} {c.title}")
        for r in RULES:
            print(f"{r.id:8} log: {r.title} ({r.severity})")
        for issue in knownissues.ISSUES:
            print(f"KNI001   F5 known issue {issue.id}: {issue.title}")
        return EXIT_OK

    if not os.path.isfile(args.path) and not os.path.isdir(args.path):
        parser.error(f"{args.path} does not exist")
    options = _options(parser, args) if args.command == "analyze" else {}
    times = {}
    for option in ("now", "since", "until"):
        text = getattr(args, option, None)
        if text:
            times[option] = parse_time(text) or parse_time(text + "T00:00:00Z")
            if times[option] is None:
                parser.error(f"--{option} needs an ISO time such as 2026-01-31T12:00:00Z")

    bundle = load(args.path)
    if os.path.isfile(args.path) and len(bundle.files) == 1 and bundle.files[0].category == "error":
        parser.error(f"{args.path} cannot be read as a tar archive: {bundle.files[0].detail}")
    if not bundle.files:
        parser.error(f"{args.path} holds no files")
    if args.command == "inventory":
        sys.stdout.write(report.inventory(bundle))
        return EXIT_OK

    moments = timeline.build(bundle)
    if args.command == "timeline":
        return _timeline(parser, args, bundle, moments, times)

    bundle.now, bundle.release, bundle.manifest = times.get("now"), options.get("release"), options.get("manifest")
    bundle.platform = None if args.mode == "auto" else args.mode
    bundle.mode = None  # work it out again, now that the options are known
    findings, results = run_all(bundle)
    known, result = knownissues.match(bundle, findings)
    findings += known
    results.append(result)
    timeline.add_first_seen(bundle, findings, moments)
    if not args.flat:
        causes.link(bundle, findings)
    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    wanted = SEVERITIES.index(args.min_severity)
    # A mild finding still matters when it explains a severe one.
    keep = {id(f) for f in findings if SEVERITIES.index(f.severity) <= wanted}
    for f in [f for f in findings if id(f) in keep]:
        while f.cause:
            f = f.cause
            keep.add(id(f))
    shown = [f for f in findings if id(f) in keep]
    # Exit codes come from the findings before redaction, which only changes words.
    redacted = _redact(parser, args, bundle, findings, results, moments)
    if args.format == "html":
        text = html.render(bundle, shown, results, moments, redacted, args.flat)
    elif args.format == "json":
        text = report.as_json(bundle, shown, results, moments) + "\n"
    elif args.format == "markdown":
        text = report.as_markdown(bundle, shown, results, moments, args.flat)
    else:
        color = _color(args)
        text = report.as_text(bundle, shown, results, moments, color, args.verbose, args.flat)
    _write(parser, args, text)

    if args.fail_on == "never":
        return EXIT_OK
    limit = SEVERITIES.index(args.fail_on)
    return EXIT_FINDINGS if any(SEVERITIES.index(f.severity) <= limit for f in findings) else EXIT_OK
