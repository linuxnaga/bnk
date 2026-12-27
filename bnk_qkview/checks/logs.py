"""Turn log signatures into findings, one per signature and component."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterator, List, Tuple

from ..logrules import RULES_BY_ID
from ..model import SEVERITIES, Bundle, Finding, LogHit
from . import NotEnoughData, check


@check("LOGS", "Known error messages in logs")
def signatures(bundle: Bundle) -> Iterator[Finding]:
    if not bundle.has("text"):
        raise NotEnoughData("no text files in the bundle")
    groups: Dict[Tuple[str, str], List[LogHit]] = defaultdict(list)
    for hit in bundle.log_hits:
        groups[(hit.rule_id, hit.component)].append(hit)
    for (rule_id, component), hits in sorted(groups.items(), key=lambda g: (
            SEVERITIES.index(RULES_BY_ID[g[0][0]].severity), g[0])):
        rule = RULES_BY_ID[rule_id]
        total = sum(h.count for h in hits)
        times = [t for h in hits for t in (h.first, h.last) if t]
        summary = f"{total} line{'s' if total != 1 else ''} in {len(hits)} file{'s' if len(hits) != 1 else ''}"
        if times:
            summary += f", from {min(times):%Y-%m-%d %H:%M:%S} to {max(times):%Y-%m-%d %H:%M:%S} UTC"
        samples = [f"{h.source}:{n}: {text}" for h in hits for n, text in h.samples]
        yield Finding(rule.id, rule.severity, rule.title, component or "unknown component",
                      [summary] + samples[:3], rule.fix, [h.source for h in hits], rule.doc,
                      topic="log-" + rule.id, component=component)
