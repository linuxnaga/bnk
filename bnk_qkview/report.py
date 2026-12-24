"""Render results as text, Markdown or JSON."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List

from . import __version__
from .model import CRITICAL, SEVERITIES, WARNING, Bundle, CheckResult, Finding, clean, dig

_COLOR = {CRITICAL: "\033[1;31m", WARNING: "\033[1;33m", "info": "\033[1;36m"}
_UNREAD = ("error",)


def summary(bundle: Bundle) -> Dict[str, Any]:
    nodes = bundle.of("Node")
    when = bundle.reference_time
    return {
        "path": bundle.root,
        "bundle_time": when.isoformat() if when else None,
        "kubernetes": sorted({str(dig(n.raw, "status", "nodeInfo", "kubeletVersion")) for n in nodes
                              if dig(n.raw, "status", "nodeInfo", "kubeletVersion")}),
        "bnk_manifest": sorted({str(c.spec["manifestVersion"]) for c in bundle.of("CNEInstance")
                                if c.spec.get("manifestVersion")}),
        "files": dict(Counter(f.category for f in bundle.files)),
        "resources": dict(sorted(Counter(r.kind for r in bundle.resources).items())),
    }


def as_json(bundle: Bundle, findings: List[Finding], results: List[CheckResult]) -> str:
    return json.dumps({
        "tool": "bnk-qkview", "version": __version__, "bundle": summary(bundle),
        "findings": [{**vars(f), "evidence": [clean(e, 600) for e in f.evidence]} for f in findings], "checks": [vars(r) for r in results],
        "unread_files": [vars(f) for f in bundle.files if f.category in _UNREAD],
    }, indent=2, default=str)


def _facts(bundle: Bundle) -> List[str]:
    s = summary(bundle)
    out = [f"Bundle: {clean(s['path'])}"]
    if s["bundle_time"]:
        out.append(f"Newest event or log time: {s['bundle_time']}")
    if s["bnk_manifest"]:
        out.append("BNK release manifest: " + clean(", ".join(s["bnk_manifest"])))
    if s["kubernetes"]:
        out.append("Kubernetes: " + clean(", ".join(s["kubernetes"])))
    out.append(f"Read {len(bundle.files)} files and {len(bundle.resources)} Kubernetes objects")
    return out


def _counts(findings: List[Finding]) -> str:
    c = Counter(f.severity for f in findings)
    return ", ".join(f"{c[s]} {s}" for s in SEVERITIES)


def as_text(bundle: Bundle, findings: List[Finding], results: List[CheckResult], color: bool = False,
            verbose: bool = False) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}\033[0m" if color else text

    out = _facts(bundle) + ["", f"Findings: {_counts(findings)}"]
    for f in findings:
        out += ["", paint(f"[{f.severity.upper()}]", _COLOR[f.severity]) + f" {f.check} {f.title}"]
        if f.subject:
            out.append(f"  Where:    {clean(f.subject)}")
        out += [("  Evidence: " if i == 0 else "            ") + clean(e, 600) for i, e in enumerate(f.evidence)]
        if f.fix:
            out.append(f"  Next:     {f.fix}")
        if f.sources:
            more = f" and {len(f.sources) - 3} more" if len(f.sources) > 3 else ""
            out.append("  Files:    " + ", ".join(clean(s) for s in f.sources[:3]) + more)
        if f.doc:
            out.append(f"  Docs:     {f.doc}")

    out.append("")
    skipped = [r for r in results if r.status == "skipped"]
    broken = [r for r in results if r.status == "error"]
    passed = [r for r in results if r.status == "ok"]
    out.append(f"Checks: {len(passed)} passed, {sum(r.status == 'found' for r in results)} with findings, "
               f"{len(skipped)} skipped, {len(broken)} failed to run")
    if verbose:
        out += [f"  passed   {r.check}  {r.title}" for r in passed]
    out += [f"  skipped  {r.check}  {r.title}: {r.reason}" for r in skipped]
    out += [f"  FAILED   {r.check}  {r.title}: {clean(r.reason)}" for r in broken]
    unread = [f for f in bundle.files if f.category in _UNREAD]
    if unread:
        out.append(f"{len(unread)} files could not be read. Run the inventory command to list them.")
    if not bundle.resources:
        out.append("No Kubernetes objects were found. Some qkviews leave them out unless they are asked for, so "
                   "most checks could not run.")
    return "\n".join(out) + "\n"


def _md(text: Any) -> str:
    out = clean(text, 600)
    for ch in "\\`*_[]<>|":
        out = out.replace(ch, "\\" + ch)
    return out


def as_markdown(bundle: Bundle, findings: List[Finding], results: List[CheckResult]) -> str:
    out = ["# BNK qkview review", ""] + [f"- {_md(x)}" for x in _facts(bundle)]
    out += ["", f"## Findings: {_counts(findings)}"]
    for f in findings:
        out += ["", f"### {f.severity.capitalize()}: {_md(f.title)} ({f.check})", ""]
        if f.subject:
            out.append(f"**Where:** {_md(f.subject)}\n")
        out += [f"- {_md(e)}" for e in f.evidence]
        if f.fix:
            out.append(f"\n**Next:** {_md(f.fix)}")
        if f.doc:
            out.append(f"\n[F5 documentation]({f.doc})")
    out += ["", "## Checks", "", "| Check | What it looks at | Result |", "|---|---|---|"]
    out += [f"| {r.check} | {_md(r.title)} | {r.status}{': ' + _md(r.reason) if r.reason else ''} |" for r in results]
    return "\n".join(out) + "\n"


def inventory(bundle: Bundle) -> str:
    out = _facts(bundle) + ["", "Files by how they were understood:"]
    out += [f"  {n:6}  {c}" for c, n in Counter(f.category for f in bundle.files).most_common()]
    out += ["", "Kubernetes objects:"]
    out += [f"  {n:6}  {clean(k)}" for k, n in sorted(Counter(r.kind for r in bundle.resources).items())] or ["  none"]
    out += ["", "Files:"]
    out += [f"  {f.category:14} {clean(f.path)}{'  (' + clean(f.detail) + ')' if f.detail else ''}" for f in bundle.files]
    return "\n".join(out) + "\n"
