"""A single HTML file that can be sent to someone. No scripts and nothing loaded from elsewhere."""

from __future__ import annotations

from collections import Counter
from html import escape
from typing import List

from . import __version__
from .causes import Node, tree
from .model import SEVERITIES, Bundle, CheckResult, Finding, Moment, clean
from .report import NOTE, facts, headline, others
from .timeline import first_trouble

MAX_MOMENTS = 500

_CSS = """
:root{--bg:#fff;--fg:#1c2330;--soft:#5a6475;--line:#d9dee6;--card:#f7f8fa;--critical:#b3261e;--warning:#8a5a00;--info:#1f5fa8}
@media (prefers-color-scheme:dark){:root{--bg:#14181f;--fg:#e6e9ee;--soft:#a3adbd;--line:#323a47;--card:#1c222c;
--critical:#ff8a80;--warning:#f2c063;--info:#8ab8f0}}
*{box-sizing:border-box}
body{margin:0 auto;max-width:62rem;padding:2rem 1.25rem 4rem;background:var(--bg);color:var(--fg);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
h1{font-size:1.7rem;margin:0 0 .25rem}h2{font-size:1.25rem;margin:2.5rem 0 .75rem}h3{font-size:1.05rem;margin:0 0 .5rem}
p{margin:.5rem 0}ul{margin:.4rem 0;padding-left:1.25rem}a{color:var(--info)}
.soft{color:var(--soft)}.lead{font-size:1.1rem}
.note{border:1px solid var(--line);border-radius:6px;padding:.6rem .9rem;margin:1rem 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:1rem 1.1rem;margin:0 0 1rem;break-inside:avoid}
.tag{font-size:.8rem;font-weight:700}
.critical{color:var(--critical)}.warning{color:var(--warning)}.info{color:var(--info)}
.where,.evidence,td{overflow-wrap:anywhere}
.evidence{font:.85rem/1.5 ui-monospace,Consolas,monospace;list-style:none;padding:0}
.effects{border-top:1px solid var(--line);margin-top:.8rem;padding-top:.6rem}
summary{cursor:pointer}.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{text-align:left;vertical-align:top;padding:.4rem .6rem;border-bottom:1px solid var(--line)}
th{color:var(--soft);font-weight:600}td.time{white-space:nowrap;font-variant-numeric:tabular-nums}
@media print{body{max-width:none;padding:0}.card{background:none}}
"""


def _e(text: object, limit: int = 600) -> str:
    return escape(clean(text, limit))


def _details(f: Finding) -> List[str]:
    out = []
    if f.since:
        out.append(f'<p class="soft">Since {f.since:%Y-%m-%d %H:%M:%S} UTC</p>')
    if f.evidence:
        out.append('<ul class="evidence">' + "".join(f"<li>{_e(x)}</li>" for x in f.evidence) + "</ul>")
    if f.fix:
        out.append(f"<p><strong>Next:</strong> {_e(f.fix, 1200)}</p>")
    if f.sources:
        more = f" and {len(f.sources) - 3} more" if len(f.sources) > 3 else ""
        out.append(f'<p class="soft where">Files: {_e(", ".join(f.sources[:3]))}{more}</p>')
    if f.doc:
        out.append(f'<p><a href="{escape(f.doc)}" rel="noreferrer">F5 documentation</a></p>')
    return out


def _effects(node: Node) -> List[str]:
    out = ["<ul>"]
    for child in node.children:
        f, link = child.finding, child.finding.links[0]
        out.append(f'<li><details><summary><span class="tag {f.severity}">{f.severity.capitalize()}</span> {_e(f.title)}: '
                   f'<span class="where">{_e(f.subject)}</span></summary>')
        out.append(f'<p>{"Direct" if link.direct else "Likely"} link: {_e(link.why)}.</p>')
        if len(f.links) > 1:
            out.append(f"<p>Could also come from: {_e(others(f))}.</p>")
        out += _details(f) + ["</details>"]
        if child.children:
            out += _effects(child)
        out.append("</li>")
    return out + ["</ul>"]


def _card(node: Node) -> List[str]:
    f = node.finding
    out = ['<section class="card">', f'<h3><span class="tag {f.severity}">{f.severity.capitalize()}</span> {_e(f.title)} '
           f'<span class="soft">{f.check}</span></h3>']
    if f.subject:
        out.append(f'<p class="where">{_e(f.subject)}</p>')
    out += _details(f)
    if node.children:
        count = len(node.all()) - 1
        out += ['<div class="effects">', f"<p><strong>Explains {count} other finding{'s' if count != 1 else ''}</strong></p>"]
        out += _effects(node) + ["</div>"]
    return out + ["</section>"]


def render(bundle: Bundle, findings: List[Finding], results: List[CheckResult], moments: List[Moment],
           redacted: bool, flat: bool = False) -> str:
    nodes = [Node(f, []) for f in findings] if flat else tree(findings)
    first = first_trouble(moments)
    out = ['<!DOCTYPE html>', '<html lang="en">', "<head>", '<meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
           "<title>BNK qkview review</title>", f"<style>{_CSS}</style>", "</head>", "<body>", "<h1>BNK qkview review</h1>",
           f'<p class="lead">{_e(headline(findings, nodes))}.</p>']
    if first:
        out.append(f"<p>First sign of trouble: <strong>{first.when:%Y-%m-%d %H:%M:%S} UTC</strong>, "
                   f"{_e(first.subject)}: {_e(first.text)}</p>")
    out.append('<p class="note">' + (
        "Names, addresses and host names were replaced by labels such as node-1. A name that appears only inside a log "
        "line can remain, so read this report before you share it." if redacted else
        "This report is not redacted. It holds the names and addresses of the cluster.") + "</p>")
    out += ['<ul class="soft">'] + [f"<li>{_e(x)}</li>" for x in facts(bundle)] + ["</ul>", "<h2>Findings</h2>"]
    for node in nodes:
        out += _card(node)
    if not findings:
        out.append("<p>No check found a problem. See below for the checks that could not run.</p>")

    problems = [m for m in moments if m.problem]
    listed = moments if len(moments) <= MAX_MOMENTS else problems[:MAX_MOMENTS]
    out += ["<h2>Timeline</h2>"]
    if listed:
        if len(listed) < len(moments):
            out.append(f"<p>Showing the first {len(listed)} problems out of {len(moments)} entries.</p>")
        out += ['<div class="scroll"><table><thead><tr><th>Time (UTC)</th><th>Type</th><th>Where</th><th>What</th></tr></thead><tbody>']
        for m in listed:
            kind = f'<span class="tag critical">problem</span><br>{m.kind}' if m.problem else m.kind
            times = f" (x{m.count})" if m.count > 1 else ""
            out.append(f'<tr><td class="time">{m.when:%Y-%m-%d %H:%M:%S}</td><td>{kind}</td><td>{_e(m.subject)}</td>'
                       f"<td>{_e(m.text)}{times}</td></tr>")
        out += ["</tbody></table></div>"]
    out.append(f'<p class="soft">{_e(NOTE)}</p>')

    count = Counter(r.status for r in results)
    words = {"ok": "passed", "found": "with findings", "skipped": "skipped", "error": "failed to run"}
    out += ["<h2>Checks</h2>", "<p>" + ", ".join(f"{count[s]} {w}" for s, w in words.items()) + ".</p>",
            "<details><summary>All checks</summary>", '<div class="scroll"><table><thead><tr><th>Check</th><th>What it looks at</th>'
            "<th>Result</th></tr></thead><tbody>"]
    for r in results:
        reason = f": {_e(r.reason)}" if r.reason else ""
        out.append(f"<tr><td>{r.check}</td><td>{_e(r.title)}</td><td>{words[r.status].replace('with findings', 'found something')}{reason}</td></tr>")
    out += ["</tbody></table></div></details>", f'<p class="soft">Made by bnk-qkview {__version__}.</p>', "</body>", "</html>"]
    return "\n".join(out) + "\n"
