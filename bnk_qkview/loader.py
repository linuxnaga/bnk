"""Read a qkview, extracted or still packed.

F5 does not publish the internal layout of a BNK qkview, so nothing here
depends on fixed paths. Every file is classified by what it contains, and
`FileRecord`s say how each one was understood.

The bundle is untrusted input: symlinks are not followed, nothing is written
to disk or executed, and every read is bounded.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import stat
import tarfile
import zlib
from typing import IO, Any, Dict, Iterator, List, Optional, Tuple

import yaml

from .logrules import NEEDLES, RULES, component_of
from .model import Bundle, FileRecord, LogHit, Resource, clean, parse_time

MAX_STRUCTURED = 128 * 1024 * 1024
MAX_YAML = 32 * 1024 * 1024  # YAML parsing is slow and larger than its input in memory
MAX_TEXT = 4 * 1024 * 1024 * 1024
MAX_LINE = 64 * 1024
MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_MEMBERS = 200_000
BLOCK = 1024 * 1024
SAMPLES = 3

_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_TAR = (".tar", ".tar.gz", ".tgz")
_CORE = re.compile(r"(^|/)core([._-][^/]*)?$|\.core(\.(gz|lz4|zst))?$", re.I)
_CORE_NOT = re.compile(r"\.(json|ya?ml|txt|log|md|conf|py|sh)$", re.I)
_YAML_START = re.compile(r"\A(?:\s*(?:#[^\n]*)?\n)*(?:---|- ?|apiVersion:|kind:|items:|metadata:)", re.M)

# Items inside a typed list from the Kubernetes API carry no kind of their own.
_PLURALS = {
    "pods": "Pod", "nodes": "Node", "events": "Event", "services": "Service",
    "endpoints": "Endpoints", "endpointslices": "EndpointSlice",
    "deployments": "Deployment", "daemonsets": "DaemonSet", "statefulsets": "StatefulSet",
    "jobs": "Job", "persistentvolumeclaims": "PersistentVolumeClaim", "pvc": "PersistentVolumeClaim",
    "pvcs": "PersistentVolumeClaim", "storageclasses": "StorageClass",
    "certificates": "Certificate", "clusterissuers": "ClusterIssuer", "issuers": "Issuer",
    "gateways": "Gateway", "gatewayclasses": "GatewayClass", "httproutes": "HTTPRoute",
    "grpcroutes": "GRPCRoute", "l4routes": "L4Route", "referencegrants": "ReferenceGrant",
    "licenses": "License", "cneinstances": "CNEInstance", "bnkgatewayclasses": "BnkGatewayClass",
    "f5-spk-vlans": "F5SPKVlan", "f5-spk-egresses": "F5SPKEgress", "f5-spk-snatpools": "F5SPKSnatpool",
    "f5-spk-staticroutes": "F5SPKStaticRoute", "f5-big-fw-policies": "F5BigFwPolicy",
    "f5-big-fw-rulelists": "F5BigFwRulelist", "f5-big-cne-addresslists": "F5BigCneAddresslist",
    "f5-big-cne-portlists": "F5BigCnePortlist", "f5-big-cne-irules": "F5BigCneIrule",
    "f5-big-log-hslpubs": "F5BigLogHslpub", "f5-big-log-profiles": "F5BigLogProfile",
    "vrfs": "Vrf", "vxlans": "Vxlan", "globalroutingconfigs": "GlobalRoutingConfig", "routingconfigs": "RoutingConfig",
    "routingtemplates": "RoutingTemplate", "infras": "Infra", "gatewaysettings": "GatewaySettings",
    "egressgateways": "EgressGateway", "secpolicies": "SecPolicy", "netpolicies": "NetPolicy",
    "bnksecpolicies": "BNKSecPolicy", "bnknetpolicies": "BNKNetPolicy", "namespaces": "Namespace",
    "configmaps": "ConfigMap", "secrets": "Secret", "network-attachment-definitions": "NetworkAttachmentDefinition",
}
_POD_TABLE = re.compile(rb"(NAMESPACE\s+)?NAME\s+READY\s+STATUS\s+RESTARTS")
_LICENSE_KEYS = ("LicenseStatus", "InitialRegistrationStatus", "SwitchLicenseStatus")


def load(root: str, on_file=None) -> Bundle:
    bundle = Bundle(root=root)
    seen: set = set()
    if os.path.isfile(root):
        with open(root, "rb") as fh:
            _archive(bundle, seen, "", os.path.getsize(root), fh, depth=-1)
        return _finish(bundle)
    for path, size in _walk(root, bundle):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if on_file:
            on_file(rel)
        try:
            with open(path, "rb") as fh:
                _file(bundle, seen, rel, size, fh, depth=0)
        except OSError as exc:
            bundle.files.append(FileRecord(rel, size, "error", exc.strerror or type(exc).__name__))
    return _finish(bundle)


def _finish(bundle: Bundle) -> Bundle:
    for r in bundle.of("Event"):
        for key in ("lastTimestamp", "eventTime"):
            bundle.note_time(parse_time(r.raw.get(key)))
    return bundle


def _walk(root: str, bundle: Bundle) -> Iterator[Tuple[str, int]]:
    def denied(exc: OSError) -> None:
        rel = os.path.relpath(exc.filename or root, root)
        bundle.files.append(FileRecord(rel, 0, "error", exc.strerror or "cannot read directory"))

    for folder, dirs, names in os.walk(root, followlinks=False, onerror=denied):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(folder, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                yield path, info.st_size


def _file(bundle: Bundle, seen: set, rel: str, size: int, fh: IO[bytes], depth: int) -> None:
    def record(category: str, detail: str = "") -> None:
        bundle.files.append(FileRecord(rel, size, category, detail))

    lower = rel.lower()
    if size == 0:
        return record("empty")
    if _CORE.search(rel) and not _CORE_NOT.search(rel):
        return record("core")
    if lower.endswith(_TAR):
        return _archive(bundle, seen, rel, size, fh, depth)

    stream: IO[bytes] = fh
    if lower.endswith(".gz"):
        stream = gzip.GzipFile(fileobj=fh)
    buffered = io.BufferedReader(stream, 1 << 16) if not isinstance(stream, io.BufferedReader) else stream
    try:
        head = buffered.peek(4096)[:4096]
        if b"\0" in head:
            return record("binary")
        found = _structured(bundle, seen, rel, buffered, head)
        if isinstance(found, bytes):  # already consumed, but it is only text
            _text(bundle, rel, io.BytesIO(found), record)
        elif found:
            record(*found)
        else:
            _text(bundle, rel, buffered, record)
    except (OSError, EOFError, zlib.error) as exc:
        record("error", clean(exc, 120) or type(exc).__name__)


def _archive(bundle: Bundle, seen: set, rel: str, size: int, fh: IO[bytes], depth: int) -> None:
    """Read a tar file in place. `rel` is empty for the qkview itself, so that its files have the
    same paths as when it is extracted first."""
    label = rel or os.path.basename(bundle.root)
    if depth >= MAX_ARCHIVE_DEPTH:
        bundle.files.append(FileRecord(label, size, "error", "archives nested too deeply, not read"))
        return
    count = 0
    try:
        with tarfile.open(fileobj=fh, mode="r|*") as tar:
            for member in tar:
                if count >= MAX_ARCHIVE_MEMBERS:
                    raise tarfile.TarError("too many members, the rest were not read")
                if not member.isreg():
                    continue
                count += 1
                inner = tar.extractfile(member)
                if inner is not None:
                    _file(bundle, seen, f"{rel}!{member.name}" if rel else re.sub(r"^\./", "", member.name), member.size, inner, depth + 1)
        bundle.files.append(FileRecord(label, size, "archive", f"{count} files read in place"))
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        bundle.files.append(
            FileRecord(label, size, "error", f"archive only partly read ({count} files): {clean(exc, 120)}")
        )


# --- structured files -------------------------------------------------------


def _structured(bundle: Bundle, seen: set, rel: str, stream: IO[bytes], head: bytes) -> Any:
    """Return a (category, detail) record, the bytes if only text, or None if nothing was read."""
    name = rel.lower()[:-3] if rel.lower().endswith(".gz") else rel.lower()
    text_head = head.decode("utf-8", "replace").lstrip("\ufeff")
    jsonish = text_head.lstrip()[:1] in ("{", "[")
    yamlish = name.endswith((".yaml", ".yml")) or bool(_YAML_START.match(text_head))
    if name.endswith(".log") or not (jsonish or yamlish) or _is_json_log(text_head):
        return None

    limit = MAX_STRUCTURED if jsonish else MAX_YAML
    data = stream.read(limit + 1)
    if len(data) > limit:
        return ("error", f"larger than {limit >> 20} MiB, not parsed")
    docs = _parse(data, jsonish, yamlish)
    if docs is None:
        return data

    before = len(bundle.resources)
    licenses = len(bundle.license_status)
    for doc in docs:
        _collect(bundle, seen, rel, doc, _hint(name), 0)
    added = len(bundle.resources) - before
    if len(bundle.license_status) > licenses:
        return ("license-status",)
    if added:
        return ("resources", f"{added} objects")
    return data


def _is_json_log(head: str) -> bool:
    """One JSON record per line, and not a Kubernetes object. TMM and CWC log this way."""
    first, newline, rest = head.partition("\n")
    if not newline or not rest.strip():
        return False
    try:
        record = json.loads(first)
    except (ValueError, RecursionError):
        return False
    return isinstance(record, dict) and not any(k in record for k in ("metadata", "items", *_LICENSE_KEYS))


def _parse(data: bytes, jsonish: bool, yamlish: bool) -> Optional[List[Any]]:
    if jsonish:
        try:
            return [json.loads(data.decode("utf-8-sig", "replace"))]
        except (ValueError, RecursionError):
            pass
        # One Kubernetes object per line. Logs look the same and simply yield no objects.
        docs = []
        for line in data.splitlines():
            if b'"metadata"' in line:
                try:
                    docs.append(json.loads(line))
                except (ValueError, RecursionError):
                    pass
        return docs or None
    if yamlish:
        try:
            # Aliases can expand a small file without bound, and kubectl never writes them.
            if b"&" in data and any(isinstance(t, yaml.AliasToken) for t in yaml.scan(data, Loader=_Loader)):
                return None
            return list(yaml.load_all(data, Loader=_Loader))
        except (yaml.YAMLError, RecursionError, ValueError):
            return None
    return None


def _hint(name: str) -> str:
    """Guess a kind from the file name, or the folder it is in."""
    parts = name.replace("!", "/").split("/")
    for part in reversed(parts[-2:]):
        stem = part.split(".")[0]
        for word in (stem, *re.split(r"[_\s]", stem)):
            if word in _PLURALS:
                return _PLURALS[word]
            if word + "s" in _PLURALS:
                return _PLURALS[word + "s"]
    return ""


def _collect(bundle: Bundle, seen: set, rel: str, doc: Any, hint: str, depth: int) -> None:
    if depth > 6:
        return
    if isinstance(doc, list):
        for item in doc:
            if isinstance(item, (dict, list)):
                _collect(bundle, seen, rel, item, hint, depth + 1)
        return
    if not isinstance(doc, dict):
        return
    kind = doc.get("kind") if isinstance(doc.get("kind"), str) else ""

    if isinstance(doc.get("items"), list):
        inner = kind[:-4] if kind.endswith("List") and kind != "List" else hint
        if inner:
            bundle.listed.add(inner)
        for item in doc["items"]:
            if isinstance(item, dict):
                if inner and not item.get("kind"):
                    item = {"apiVersion": doc.get("apiVersion", ""), **item, "kind": inner}
                _collect(bundle, seen, rel, item, inner, depth + 1)
        return

    meta = doc.get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("name"), str):
        kind = kind or _shape(doc) or hint
        if kind:
            _add(bundle, seen, Resource(kind, doc, rel))
        return

    if any(isinstance(doc.get(k), dict) for k in _LICENSE_KEYS):
        bundle.license_status.append((rel, doc))
        return
    for key, value in doc.items():
        if isinstance(value, (dict, list)):
            _collect(bundle, seen, rel, value, _PLURALS.get(str(key).lower(), hint), depth + 1)


def _shape(doc: Dict[str, Any]) -> str:
    spec = doc.get("spec")
    if isinstance(spec, dict) and isinstance(spec.get("containers"), list):
        return "Pod"
    if isinstance(doc.get("involvedObject"), dict):
        return "Event"
    return ""


def _add(bundle: Bundle, seen: set, resource: Resource) -> None:
    key = (resource.kind, resource.group, resource.namespace, resource.name)
    if key not in seen:
        seen.add(key)
        bundle.resources.append(resource)


# --- text files -------------------------------------------------------------


def _candidates(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """Lines which hold any needle, with their 1-based number inside the block."""
    low = data.lower()
    starts = set()
    for needle in NEEDLES:
        at = low.find(needle)
        while at >= 0:
            starts.add(low.rfind(b"\n", 0, at) + 1)
            end = low.find(b"\n", at)
            if end < 0:
                break
            at = low.find(needle, end)
    number = 1
    previous = 0
    for start in sorted(starts):
        number += data.count(b"\n", previous, start)
        previous = start
        end = data.find(b"\n", start)
        end = len(data) if end < 0 else end
        yield number, data[start:min(end, start + MAX_LINE)]


def _text(bundle: Bundle, rel: str, stream: IO[bytes], record) -> None:
    component = component_of(rel)
    rules = [r for r in RULES if not r.components or component in r.components or not component]
    hits: Dict[str, LogHit] = {}
    lines = read = 0
    last = b""
    while read < MAX_TEXT:
        data = stream.read(BLOCK)
        if not data:
            break
        if not data.endswith(b"\n"):
            data += stream.readline(MAX_LINE)
        if not read and _POD_TABLE.match(data):
            data += stream.read(MAX_YAML)
            return record("pod-table", f"{_pod_table(bundle, rel, data.decode('utf-8', 'replace'))} pods")
        read += len(data)
        for number, raw in _candidates(data):
            line = raw.decode("utf-8", "replace")
            when = parse_time(line[:200])
            for rule in rules:
                if not rule.matches(line):
                    continue
                hit = hits.get(rule.id)
                if hit is None:
                    hit = hits[rule.id] = LogHit(rule.id, rel, component)
                hit.count += 1
                hit.first = hit.first or when
                hit.last = when or hit.last
                if len(hit.samples) < SAMPLES:
                    hit.samples.append((lines + number, clean(line.strip())))
        lines += data.count(b"\n") + (not data.endswith(b"\n"))
        last = data
    for raw in last[-64 * 1024:].splitlines()[-20:]:
        bundle.note_time(parse_time(raw[:200].decode("utf-8", "replace")))
    bundle.log_hits.extend(hits.values())
    detail = f"{lines} lines" + (f", {component}" if component else "")
    record("text", detail + (", truncated" if read >= MAX_TEXT else ""))


def _pod_table(bundle: Bundle, rel: str, text: str) -> int:
    """`kubectl get pods` output. Enough is known to report unhealthy pods."""
    header, _, body = text.partition("\n")
    namespaced = header.startswith("NAMESPACE")
    rows = 0
    known = {(r.namespace, r.name) for r in bundle.of("Pod")}
    for line in body.splitlines():
        cols = line.split()
        if len(cols) < (5 if namespaced else 4):
            continue
        namespace = cols.pop(0) if namespaced else ""
        ready = re.fullmatch(r"(\d+)/(\d+)", cols[1])
        if not ready:
            continue
        rows += 1
        if (namespace, cols[0]) in known:
            continue
        bundle.resources.append(Resource("PodRow", {
            "metadata": {"name": cols[0], "namespace": namespace},
            "ready": int(ready.group(1)), "total": int(ready.group(2)),
            "state": cols[2], "restarts": int(cols[3]) if cols[3].isdigit() else 0,
        }, rel))
    return rows
