"""Data types shared by the loader, the checks and the reports."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

CRITICAL, WARNING, INFO = "critical", "warning", "info"
SEVERITIES = (CRITICAL, WARNING, INFO)  # most severe first

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_JWT = re.compile(r"eyJ[\w-]{5,}(?:\.[\w-]*){0,2}")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}")
_SECRET_PAIR = re.compile(
    r"(?i)([\"']?\b(?:password|passwd|secret_?key|api_?key|access_?token|token)[\"']?\s*[:=]\s*[\"']?)"
    r"[^\s\"',}]{4,}"
)


def clean(text: Any, limit: int = 400) -> str:
    """Make bundle text safe to show: no secrets, no terminal control codes."""
    out = str(text).replace("\t", " ").replace("\n", " ")
    out = _CONTROL.sub("", out)
    out = _JWT.sub("[redacted-jwt]", out)
    out = _BEARER.sub(r"\1 [redacted]", out)
    out = _SECRET_PAIR.sub(r"\1[redacted]", out)
    return out if len(out) <= limit else out[: limit - 3] + "..."


def dig(obj: Any, *path: Any, default: Any = None) -> Any:
    """Nested lookup which tolerates missing keys and wrong types."""
    for key in path:
        if isinstance(obj, dict):
            obj = obj.get(key)
        elif isinstance(obj, list) and isinstance(key, int) and -len(obj) <= key < len(obj):
            obj = obj[key]
        else:
            return default
    return default if obj is None else obj


def as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in as_list(value) if isinstance(v, dict)]


def as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


_TIME = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,]\d+)?\s?(Z|[+-]\d\d:?\d\d)?")


_EPOCH = re.compile(r"\"(?:ts|time|timestamp)\"\s*:\s*\"?(1\d{9})(?:\.\d+)?(?![\d-])")


def parse_time(text: Any) -> Optional[datetime]:
    """First ISO-8601 time in the text, in UTC. A time with no zone is read as UTC."""
    if isinstance(text, datetime):
        return text if text.tzinfo else text.replace(tzinfo=timezone.utc)
    m = _TIME.search(str(text or ""))
    if not m:
        epoch = _EPOCH.search(str(text or ""))
        return datetime.fromtimestamp(int(epoch.group(1)), timezone.utc) if epoch else None
    zone = m.group(3) or "Z"
    zone = "+0000" if zone == "Z" else zone.replace(":", "")
    try:
        return datetime.strptime(m.group(1) + m.group(2) + zone, "%Y-%m-%d%H:%M:%S%z").astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


@dataclass
class Resource:
    kind: str
    raw: Dict[str, Any]
    source: str

    @property
    def name(self) -> str:
        return str(dig(self.raw, "metadata", "name", default="?"))

    @property
    def namespace(self) -> str:
        return str(dig(self.raw, "metadata", "namespace", default=""))

    @property
    def group(self) -> str:
        version = str(self.raw.get("apiVersion") or "")
        return version.rpartition("/")[0]

    @property
    def spec(self) -> Dict[str, Any]:
        value = self.raw.get("spec")
        return value if isinstance(value, dict) else {}

    @property
    def status(self) -> Dict[str, Any]:
        value = self.raw.get("status")
        return value if isinstance(value, dict) else {}

    @property
    def labels(self) -> Dict[str, Any]:
        value = dig(self.raw, "metadata", "labels")
        return value if isinstance(value, dict) else {}

    @property
    def ref(self) -> str:
        where = f"{self.namespace}/" if self.namespace else ""
        return f"{self.kind} {where}{self.name}"


@dataclass
class LogHit:
    """All lines in one file which matched one log rule."""

    rule_id: str
    source: str
    component: str
    count: int = 0
    samples: List[Tuple[int, str]] = field(default_factory=list)
    first: Optional[datetime] = None
    last: Optional[datetime] = None


@dataclass
class FileRecord:
    path: str
    size: int
    category: str  # resources, license-status, pod-table, text, core, archive, binary, empty, error
    detail: str = ""


@dataclass
class Bundle:
    root: str
    files: List[FileRecord] = field(default_factory=list)
    resources: List[Resource] = field(default_factory=list)
    license_status: List[Tuple[str, Dict[str, Any]]] = field(default_factory=list)
    log_hits: List[LogHit] = field(default_factory=list)
    latest: Optional[datetime] = None  # newest event or log time, close to collection time
    now: Optional[datetime] = None  # set by --now
    release: Optional[Tuple[int, int, int]] = None  # set by --release
    platform: Optional[str] = None  # host or dpu, set by --mode
    mode: Any = None  # filled in by modes.detect
    listed: Set[str] = field(default_factory=set)  # kinds for which the bundle holds a list, even an empty one
    manifest: Optional[Dict[str, Any]] = None  # the F5 release manifest, set by --manifest
    _index: Dict[Tuple[str, str, str], Resource] = field(default_factory=dict, repr=False)
    _indexed: int = field(default=-1, repr=False)

    @property
    def reference_time(self) -> Optional[datetime]:
        return self.now or self.latest

    def of(self, *kinds: str) -> List[Resource]:
        return [r for r in self.resources if r.kind in kinds]

    def find(self, kind: str, namespace: str, name: str) -> Optional[Resource]:
        if self._indexed != len(self.resources):
            self._index = {}
            for r in self.resources:
                self._index.setdefault((r.kind, r.namespace, r.name), r)
            self._indexed = len(self.resources)
        return self._index.get((kind, namespace, name))

    def collected(self, kind: str, namespace: Optional[str]) -> bool:
        """Whether a missing object of this kind is really missing. A qkview can leave out kinds and namespaces.

        An empty list does not say which namespace it was made for, so it only counts when no namespace is asked for.
        """
        if kind in self.listed and not namespace:
            return True
        return any(r.kind == kind and (namespace is None or r.namespace == namespace) for r in self.resources)

    def has(self, category: str) -> bool:
        return any(f.category == category for f in self.files)

    def note_time(self, when: Optional[datetime]) -> None:
        if when and when <= datetime.now(timezone.utc) and (self.latest is None or when > self.latest):
            self.latest = when


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    subject: str = ""
    evidence: List[str] = field(default_factory=list)
    fix: str = ""
    sources: List[str] = field(default_factory=list)
    doc: str = ""
    # The rest lets causes.py link findings, and is not shown as it is.
    topic: str = ""
    resource: Optional[Resource] = None
    component: str = ""
    links: List["Link"] = field(default_factory=list)  # causes, the best one first
    explains: List["Finding"] = field(default_factory=list)  # set by a known issue
    since: Optional[datetime] = None  # earliest sign of this problem in the timeline

    @property
    def cause(self) -> Optional["Finding"]:
        return self.links[0].cause if self.links else None


@dataclass
class Link:
    """Why one finding is thought to come from another."""

    cause: Finding
    why: str
    direct: bool  # True when the data names the same object, False when it only fits the usual pattern


@dataclass
class Moment:
    """One entry in the timeline."""

    when: datetime
    kind: str  # event, restart, state, change, log
    problem: bool
    subject: str
    text: str
    source: str
    count: int = 1


@dataclass
class CheckResult:
    check: str
    title: str
    status: str  # ok, found, skipped, error
    reason: str = ""


def worst(findings: Iterable[Finding]) -> Optional[str]:
    present = {f.severity for f in findings}
    return next((s for s in SEVERITIES if s in present), None)
