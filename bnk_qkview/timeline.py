"""Put everything in the bundle that has a time into one ordered list."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .checks.config import _GOOD, is_f5
from .checks.workloads import in_scope
from .logrules import RULES_BY_ID
from .model import Bundle, Finding, Moment, Resource, as_int, clean, dicts, dig, parse_time

# Normal events that help to explain a problem. The others are routine.
_USEFUL = {"Killing", "ScalingReplicaSet", "SuccessfulDelete", "NodeNotReady", "NodeReady", "RegisteredNode",
           "Rebooted", "Starting", "NodeNotSchedulable", "NodeSchedulable", "Issuing", "Reissued", "LeaderElection",
           "TaintManagerEviction", "Evicted"}
_NODE_BAD_WHEN_TRUE = {"MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable"}
_CONFIG_GROUPS = ("gateway.networking.k8s.io", "cert-manager.io")
_WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet")


def build(bundle: Bundle) -> List[Moment]:
    limit = bundle.latest
    moments = [m for source in (_events, _pods, _conditions, _changes, _logs) for m in source(bundle)]
    # A time after collection is a schedule or a bad clock, not something that happened.
    moments = [m for m in moments if limit is None or m.when <= limit or m.kind != "change"]
    moments.sort(key=lambda m: (m.when, not m.problem, m.subject))
    return moments


def _events(bundle: Bundle) -> Iterator[Moment]:
    for e in bundle.of("Event"):
        obj = e.raw.get("involvedObject") or e.raw.get("regarding") or {}
        target = Resource(str(dig(obj, "kind", default="?")), {"metadata": obj if isinstance(obj, dict) else {}}, e.source)
        warning = e.raw.get("type") == "Warning"
        reason = str(e.raw.get("reason") or "?")
        if not (in_scope(target) or target.kind == "Node") or not (warning or reason in _USEFUL):
            continue
        last = parse_time(dig(e.raw, "series", "lastObservedTime") or e.raw.get("lastTimestamp") or e.raw.get("eventTime"))
        first = parse_time(e.raw.get("firstTimestamp") or e.raw.get("eventTime")) or last
        text = clean(f"{reason}: {e.raw.get('message') or e.raw.get('note') or ''}", 240)
        count = max(as_int(e.raw.get("count")), as_int(dig(e.raw, "series", "count")), 1)
        if first:
            yield Moment(first, "event", warning, target.ref, text, e.source, count)
        if last and first and last != first:
            yield Moment(last, "event", warning, target.ref, f"(last time) {text}", e.source)


def _pods(bundle: Bundle) -> Iterator[Moment]:
    for p in bundle.of("Pod"):
        if not in_scope(p):
            continue
        created = parse_time(dig(p.raw, "metadata", "creationTimestamp"))
        if created:
            yield Moment(created, "change", False, p.ref, "pod created", p.source)
        for c in dicts(p.status.get("initContainerStatuses")) + dicts(p.status.get("containerStatuses")):
            for state in ("lastState", "state"):
                end = dig(c, state, "terminated")
                when = parse_time(dig(end, "finishedAt"))
                if when:
                    code = end.get("exitCode")
                    yield Moment(when, "restart", code != 0, p.ref,
                                 clean(f"container {c.get('name')} stopped: {end.get('reason', '?')}, exit code {code}"
                                       f" ({as_int(c.get('restartCount'))} restarts in all)"), p.source)
            again = parse_time(dig(c, "state", "running", "startedAt"))
            if again and as_int(c.get("restartCount")):
                yield Moment(again, "restart", False, p.ref, clean(f"container {c.get('name')} started again"), p.source)


def _conditions(bundle: Bundle) -> Iterator[Moment]:
    for r in bundle.resources:
        if r.kind == "Node":
            def bad(c: Dict[str, Any]) -> bool:
                return c.get("status") != "True" if c.get("type") == "Ready" else (
                    c.get("type") in _NODE_BAD_WHEN_TRUE and c.get("status") == "True")
        elif r.kind == "Pod" and in_scope(r) and r.status.get("phase") != "Succeeded":
            def bad(c: Dict[str, Any]) -> bool:
                return c.get("type") in ("Ready", "PodScheduled") and c.get("status") != "True"
        elif is_f5(r) or r.group in _CONFIG_GROUPS:
            def bad(c: Dict[str, Any]) -> bool:
                return c.get("type") in _GOOD | {"LicenseActive"} and c.get("status") != "True"
        else:
            continue
        groups = [r.status] + dicts(r.status.get("listeners")) + dicts(r.status.get("parents"))
        for c in (c for g in groups for c in dicts(g.get("conditions"))):
            when = parse_time(c.get("lastTransitionTime"))
            if when and bad(c):
                yield Moment(when, "state", True, r.ref,
                             clean(f"{c.get('type')} became {c.get('status')}: {c.get('reason', '')} {c.get('message', '')}", 240),
                             r.source)
        end = parse_time(r.status.get("notAfter")) if r.kind == "Certificate" else None
        if end and bundle.latest and end <= bundle.latest:
            yield Moment(end, "state", True, r.ref, "certificate expired", r.source)


def _changes(bundle: Bundle) -> Iterator[Moment]:
    for r in bundle.resources:
        if not (is_f5(r) or r.group in _CONFIG_GROUPS or (r.kind in _WORKLOADS and in_scope(r))):
            continue
        created = parse_time(dig(r.raw, "metadata", "creationTimestamp"))
        if created:
            yield Moment(created, "change", False, r.ref, "created", r.source)
        for m in dicts(dig(r.raw, "metadata", "managedFields")):
            when = parse_time(m.get("time"))
            # Only spec edits count. Controllers rewrite status all the time.
            if when and when != created and m.get("subresource") != "status" and "f:spec" in (m.get("fieldsV1") or {}):
                yield Moment(when, "change", False, r.ref, clean(f"spec last changed by {m.get('manager', '?')}"), r.source)


def _logs(bundle: Bundle) -> Iterator[Moment]:
    for h in bundle.log_hits:
        where = f"{h.component or 'unknown component'} log"
        title = RULES_BY_ID[h.rule_id].title
        sample = h.samples[0][1] if h.samples else ""
        if h.first:
            yield Moment(h.first, "log", True, where, clean(f"{title}: {sample}", 240), h.source, h.count)
        if h.last and h.last != h.first:
            yield Moment(h.last, "log", True, where, f"(last time) {title}", h.source)


def undated(bundle: Bundle) -> int:
    return sum(h.count for h in bundle.log_hits if not h.first)


def add_first_seen(bundle: Bundle, findings: List[Finding], moments: List[Moment]) -> None:
    """Date each finding by the earliest sign of trouble for the same object."""
    earliest: Dict[str, datetime] = {}
    for m in moments:
        if m.problem and m.kind != "log":
            earliest.setdefault(m.subject, m.when)
    logs: Dict[Tuple[str, str], List[datetime]] = defaultdict(list)
    for h in bundle.log_hits:
        if h.first:
            logs[(h.rule_id, h.component)].append(h.first)
    for f in findings:
        if f.topic.startswith("log-"):
            f.since = min(logs.get((f.check, f.component), []), default=None)
        elif f.resource:
            f.since = earliest.get(f.resource.ref)


def first_trouble(moments: List[Moment]) -> Optional[Moment]:
    return next((m for m in moments if m.problem), None)
