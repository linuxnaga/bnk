"""Render results as text, Markdown or JSON."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List

from . import __version__
from .causes import Node, tree
from .model import CRITICAL, SEVERITIES, WARNING, Bundle, CheckResult, Finding, Moment, clean, dig
from .modes import detect
from .timeline import first_trouble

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
        "deployment": {k: v for k, v in vars(detect(bundle)).items() if v is not None and v != ""},
        "files": dict(Counter(f.category for f in bundle.files)),
        "resources": dict(sorted(Counter(r.kind for r in bundle.resources).items())),
    }


def _finding_json(f: Finding, ids: Dict[int, int]) -> Dict[str, Any]:
    return {
        "id": ids[id(f)], "check": f.check, "severity": f.severity, "title": f.title, "subject": f.subject,
        "first_seen": f.since.isoformat() if f.since else None,
        "evidence": [clean(e, 600) for e in f.evidence], "fix": f.fix, "sources": f.sources, "doc": f.doc,
        "caused_by": [{"id": ids[id(x.cause)], "confidence": "direct" if x.direct else "likely", "why": x.why}
                      for x in f.links if id(x.cause) in ids],
    }


def _moment_json(m: Moment) -> Dict[str, Any]:
    return {**vars(m), "when": m.when.isoformat()}


def as_json(bundle: Bundle, findings: List[Finding], results: List[CheckResult], moments: List[Moment]) -> str:
    ids = {id(f): n for n, f in enumerate(findings, 1)}
    first = first_trouble(moments)
    return json.dumps({
        "tool": "bnk-qkview", "version": __version__, "bundle": summary(bundle),
        "root_causes": [ids[id(n.finding)] for n in tree(findings)],
        "first_trouble": _moment_json(first) if first else None,
        "findings": [_finding_json(f, ids) for f in findings], "checks": [vars(r) for r in results],
        "unread_files": [vars(f) for f in bundle.files if f.category in _UNREAD],
    }, indent=2, default=str)


def facts(bundle: Bundle) -> List[str]:
    s = summary(bundle)
    out = [f"Bundle: {clean(s['path'])}"]
    if s["bundle_time"]:
        out.append(f"Newest event or log time: {s['bundle_time']}")
    if s["bnk_manifest"]:
        out.append("BNK release manifest: " + clean(", ".join(s["bnk_manifest"])))
    if detect(bundle).describe():
        out.append("Deployment: " + clean(detect(bundle).describe()))
    if s["kubernetes"]:
        out.append("Kubernetes: " + clean(", ".join(s["kubernetes"])))
    out.append(f"Read {len(bundle.files)} files and {len(bundle.resources)} Kubernetes objects")
    return out


def _counts(findings: List[Finding]) -> str:
    c = Counter(f.severity for f in findings)
    return ", ".join(f"{c[s]} {s}" for s in SEVERITIES)


def headline(findings: List[Finding], nodes: List[Node]) -> str:
    linked = len(findings) - len(nodes)
    out = f"Findings: {_counts(findings)}"
    if linked:
        out += f". {linked} of the {len(findings)} {'is' if linked == 1 else 'are'} explained by others, which leaves {len(nodes)} to look at"
    return out


def _others_count(node: Node) -> str:
    count = len(node.all()) - 1
    return f"{count} other finding{'s' if count != 1 else ''}"


def _start(moments: List[Moment]) -> str:
    m = first_trouble(moments)
    return f"First sign of trouble: {m.when:%Y-%m-%d %H:%M:%S} UTC, {clean(m.subject)}: {clean(m.text)}" if m else ""


def others(f: Finding) -> str:
    """Other causes that fit as well as the one it is listed under."""
    return "; ".join(f"{x.cause.check} {x.cause.title} ({x.cause.subject})" for x in f.links[1:4])


def as_text(bundle: Bundle, findings: List[Finding], results: List[CheckResult], moments: List[Moment],
            color: bool = False, verbose: bool = False, flat: bool = False) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}\033[0m" if color else text

    def full(f: Finding, pad: str = "") -> List[str]:
        lines = [paint(f"[{f.severity.upper()}]", _COLOR[f.severity]) + f" {f.check} {f.title}"]
        if f.subject:
            lines.append(f"  Where:    {clean(f.subject)}")
        if f.since:
            lines.append(f"  Since:    {f.since:%Y-%m-%d %H:%M:%S} UTC")
        lines += [("  Evidence: " if i == 0 else "            ") + clean(e, 600) for i, e in enumerate(f.evidence)]
        if f.fix:
            lines.append(f"  Next:     {f.fix}")
        if f.sources:
            more = f" and {len(f.sources) - 3} more" if len(f.sources) > 3 else ""
            lines.append("  Files:    " + ", ".join(clean(s) for s in f.sources[:3]) + more)
        if f.doc:
            lines.append(f"  Docs:     {f.doc}")
        return [pad + line for line in lines]

    def effects(node: Node, depth: int) -> List[str]:
        lines = []
        for child in node.children:
            f, link = child.finding, child.finding.links[0]
            pad = "    " + "   " * depth
            lines.append(f"{pad}-> {f.check} {f.title}: {clean(f.subject)}")
            lines.append(f"{pad}   {'direct' if link.direct else 'likely'}: {link.why}")
            if len(f.links) > 1:
                lines.append(f"{pad}   could also come from: {clean(others(f))}")
            if verbose:
                lines += full(f, pad + "   ")
            lines += effects(child, depth + 1)
        return lines

    nodes = tree(findings)
    out = facts(bundle) + [""]
    if _start(moments):
        out.append(_start(moments))
    out.append(f"Findings: {_counts(findings)}" if flat else headline(findings, nodes))
    if flat:
        for f in findings:
            out += [""] + full(f)
    else:
        for node in nodes:
            out += [""] + full(node.finding)
            if node.children:
                out.append(f"  Explains {_others_count(node)}:")
                out += effects(node, 0)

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


def as_markdown(bundle: Bundle, findings: List[Finding], results: List[CheckResult], moments: List[Moment],
                flat: bool = False) -> str:
    def effects(node: Node, depth: int) -> List[str]:
        lines = []
        for child in node.children:
            f, link = child.finding, child.finding.links[0]
            also = f" Could also come from: {_md(others(f))}." if len(f.links) > 1 else ""
            lines.append(f"{'  ' * depth}- **{_md(f.title)}** ({f.check}): {_md(f.subject)}. "
                         f"{'Direct' if link.direct else 'Likely'}: {link.why}.{also}")
            lines += effects(child, depth + 1)
        return lines

    nodes = [Node(f, []) for f in findings] if flat else tree(findings)
    out = ["# BNK qkview review", ""] + [f"- {_md(x)}" for x in facts(bundle)]
    if _start(moments):
        out.append(f"- {_md(_start(moments))}")
    out += ["", "## Findings", "", (_counts(findings) if flat else headline(findings, nodes)) + "."]
    for node in nodes:
        f = node.finding
        out += ["", f"### {f.severity.capitalize()}: {_md(f.title)} ({f.check})", ""]
        if f.subject:
            out.append(f"**Where:** {_md(f.subject)}\n")
        if f.since:
            out.append(f"**Since:** {f.since:%Y-%m-%d %H:%M:%S} UTC\n")
        out += [f"- {_md(e)}" for e in f.evidence]
        if f.fix:
            out.append(f"\n**Next:** {_md(f.fix)}")
        if f.doc:
            out.append(f"\n[F5 documentation]({f.doc})")
        if node.children:
            out += [f"\n**Explains {_others_count(node)}:**\n"] + effects(node, 0)
    out += ["", "## Checks", "", "| Check | What it looks at | Result |", "|---|---|---|"]
    out += [f"| {r.check} | {_md(r.title)} | {r.status}{': ' + _md(r.reason) if r.reason else ''} |" for r in results]
    return "\n".join(out) + "\n"


def inventory(bundle: Bundle) -> str:
    out = facts(bundle) + ["", "Files by how they were understood:"]
    out += [f"  {n:6}  {c}" for c, n in Counter(f.category for f in bundle.files).most_common()]
    out += ["", "Kubernetes objects:"]
    out += [f"  {n:6}  {clean(k)}" for k, n in sorted(Counter(r.kind for r in bundle.resources).items())] or ["  none"]
    out += ["", "Files:"]
    out += [f"  {f.category:14} {clean(f.path)}{'  (' + clean(f.detail) + ')' if f.detail else ''}" for f in bundle.files]
    return "\n".join(out) + "\n"


NOTE = ("Kubernetes keeps events for about an hour and only the last restart of each container, so the start of an "
        "older problem can be missing. Log times without a time zone are read as UTC.")


def timeline_text(bundle: Bundle, moments: List[Moment], hidden: int, undated: int, color: bool = False) -> str:
    out = facts(bundle)
    if _start(moments):
        out.append(_start(moments))
    out += ["", "Times are UTC. A ! marks a problem.", ""]
    day = None
    for m in moments:
        if m.when.date() != day:
            day = m.when.date()
            out.append(f"{day}")
        times = f" (x{m.count})" if m.count > 1 else ""
        line = f"  {m.when:%H:%M:%S} {'!' if m.problem else ' '} {m.kind:8}{clean(m.subject)}: {clean(m.text)}{times}"
        out.append(f"{_COLOR[WARNING]}{line}\033[0m" if color and m.problem else line)
    if not moments:
        out.append("  Nothing to show.")
    out.append("")
    if hidden:
        out.append(f"{hidden} entries hidden by the options you gave.")
    if undated:
        out.append(f"{undated} matching log lines have no time that could be read, and are left out.")
    return "\n".join(out + [NOTE]) + "\n"


def timeline_markdown(moments: List[Moment]) -> str:
    out = ["# BNK qkview timeline", "", NOTE, "", "| Time (UTC) | Problem | Type | Where | What |", "|---|---|---|---|---|"]
    out += [f"| {m.when:%Y-%m-%d %H:%M:%S} | {'yes' if m.problem else ''} | {m.kind} | {_md(m.subject)} | {_md(m.text)}"
            f"{f' (x{m.count})' if m.count > 1 else ''} |" for m in moments]
    return "\n".join(out) + "\n"


def timeline_json(moments: List[Moment]) -> str:
    return json.dumps([_moment_json(m) for m in moments], indent=2) + "\n"
