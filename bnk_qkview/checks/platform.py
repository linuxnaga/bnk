"""Nodes, storage and certificates."""

from __future__ import annotations

import re
from typing import Any, Iterator, List

from ..logrules import DOCS, INSTALL_DOC, ISSUES_DOC
from ..model import CRITICAL, WARNING, Bundle, Finding, Resource, clean, dicts, dig, parse_time
from ..modes import DPU, HOST, detect
from . import NotEnoughData, check
from .workloads import component_of, in_scope, pods

LABEL_DOC = DOCS + "install/bnk-host-self-managed-flo/prepare-your-computer-and-cluster/label-tmm-nodes.html"
EXPIRY_DAYS = 30


def quantity(value: Any) -> int:
    """A Kubernetes quantity, enough for hugepages and device counts."""
    m = re.fullmatch(r"(\d+)(Ki|Mi|Gi|Ti|k|M|G|T)?", str(value or "0"))
    if not m:
        return 0
    unit = {"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40, "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12}
    return int(m.group(1)) * unit.get(m.group(2) or "", 1)


def tmm_nodes(bundle: Bundle) -> List[Resource]:
    running_on = {p.spec.get("nodeName") for p in pods(bundle) if component_of(p.name) == "tmm"}
    return [n for n in bundle.of("Node") if n.labels.get("app") == "f5-tmm"
            or str(n.labels.get("f5-tmm", "")).lower() == "true" or n.name in running_on]


@check("NOD001", "Nodes are healthy", "Node")
def nodes(bundle: Bundle) -> Iterator[Finding]:
    for n in bundle.of("Node"):
        for cond in dicts(n.status.get("conditions")):
            kind, status = str(cond.get("type")), cond.get("status")
            evidence = [clean(f"{cond.get('reason', '')}: {cond.get('message', '')}")]
            if kind == "Ready" and status != "True":
                yield Finding("NOD001", CRITICAL, "Node is not Ready", n.ref, evidence,
                              "Check the kubelet, the container runtime and the network plugin on this node.", [n.source],
                              topic="node-down", resource=n)
            elif kind in ("MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable") and status == "True":
                yield Finding("NOD001", WARNING, f"Node reports {kind}", n.ref, evidence,
                              "Pods can be evicted or refused on this node until the pressure ends.", [n.source],
                              topic="node-pressure", resource=n)


def label_advice(bundle: Bundle) -> str:
    host, dpu = "kubectl label node <NODE> app=f5-tmm", "kubectl label node <DPU_NODE> f5-tmm=true"
    mode = detect(bundle).platform
    if mode:
        return f"Label the TMM nodes: {dpu if mode == DPU else host}."
    return f"Label the TMM nodes: {host} on host installs, or {dpu} on DPU installs."


@check("NOD002", "A node is labelled for TMM", "Node")
def labels(bundle: Bundle) -> Iterator[Finding]:
    if not tmm_nodes(bundle):
        yield Finding("NOD002", CRITICAL, "No node is labelled for TMM", f"{len(bundle.of('Node'))} nodes",
                      ["no node has app=f5-tmm or f5-tmm=true, and no TMM pod is placed on a node"],
                      label_advice(bundle) + " Ignore this if your CNEInstance uses another node selector.", [], LABEL_DOC,
                      topic="tmm-label")


@check("NOD003", "TMM nodes have hugepages and SR-IOV devices", "Node")
def devices(bundle: Bundle) -> Iterator[Finding]:
    chosen = [n for n in tmm_nodes(bundle) if isinstance(n.status.get("allocatable"), dict)]
    if not chosen:
        raise NotEnoughData("no TMM node with an allocatable list")
    for n in chosen:
        have = n.status["allocatable"]
        pages = {k: v for k, v in have.items() if str(k).startswith("hugepages-")}
        if not any(quantity(v) for v in pages.values()):
            yield Finding("NOD003", CRITICAL, "TMM node has no hugepages", n.ref,
                          [", ".join(f"{k}={v}" for k, v in sorted(pages.items())) or "no hugepages resource listed"],
                          "Reserve 2 MiB hugepages on the node, enough for every TMM pod it will run, and restart "
                          "the kubelet.", [n.source], LABEL_DOC,
                          topic="hugepages", resource=n)
        mode = detect(bundle).platform
        functions = {str(k): v for k, v in have.items() if re.match(r"nvidia\.com/bf3_p\d_sf$", str(k))}
        if mode == DPU and not functions and not any(quantity(v) for k, v in have.items() if str(k).startswith("nvidia.com/")):
            functions = {"nvidia.com/bf3_p0_sf": "not listed", "nvidia.com/bf3_p1_sf": "not listed"}
        for key, value in sorted(functions.items()) if mode != HOST else ():
            if quantity(value) == 0:
                yield Finding("NOD003", CRITICAL, "SR-IOV scalable function is not available", n.ref,
                              [f"{key}={value}"],
                              "Check the SR-IOV device plugin pod's log (label app=sriovdp in kube-system) and that "
                              "the scalable functions exist on the DPU.", [n.source], INSTALL_DOC,
                              topic="sriov", resource=n)


@check("PVC001", "Volume claims are bound", "PersistentVolumeClaim")
def claims(bundle: Bundle) -> Iterator[Finding]:
    for c in bundle.of("PersistentVolumeClaim"):
        phase = c.status.get("phase")
        if in_scope(c) and phase and phase != "Bound" or phase == "Lost":
            yield Finding("PVC001", CRITICAL, "Volume claim is not bound", c.ref,
                          [f"phase {clean(phase)}, storage class {clean(c.spec.get('storageClassName') or 'cluster default')}"],
                          "Pods that use this claim cannot start. Check that the storage class exists and supports the "
                          "access mode, or create a matching volume. With late-binding storage classes the claim stays "
                          "Pending until its pod is scheduled.", [c.source], ISSUES_DOC,
                          topic="pvc", resource=c)


@check("PVC002", "The CNEInstance storage class exists", "CNEInstance")
def storage_class(bundle: Bundle) -> Iterator[Finding]:
    known = {s.name for s in bundle.of("StorageClass")}
    if not known:
        raise NotEnoughData("no StorageClass data in the bundle")
    for c in bundle.of("CNEInstance"):
        name = c.spec.get("storageClassName")
        if name and name not in known:
            yield Finding("PVC002", CRITICAL, "CNEInstance names a storage class that does not exist", c.ref,
                          [clean(f"storageClassName: {name}; found: {', '.join(sorted(known))}")],
                          "Create the storage class or correct the CNEInstance. It must support ReadWriteMany.",
                          [c.source], INSTALL_DOC,
                          topic="storage-class", resource=c)


@check("CRT001", "Certificates and issuers are ready", "Certificate", "ClusterIssuer", "Issuer")
def certificates(bundle: Bundle) -> Iterator[Finding]:
    now = bundle.reference_time
    for r in bundle.of("Certificate", "ClusterIssuer", "Issuer"):
        for cond in dicts(r.status.get("conditions")):
            if cond.get("type") == "Ready" and cond.get("status") != "True":
                yield Finding("CRT001", CRITICAL, f"{r.kind} is not Ready", r.ref,
                              [clean(f"{cond.get('reason', '')}: {cond.get('message', '')}")],
                              "BNK components wait for TLS secrets signed by this issuer. After fixing an issuer, "
                              "cert-manager can wait an hour or more before it retries.", [r.source], ISSUES_DOC,
                              topic="certificate" if r.kind == "Certificate" else "issuer", resource=r)
        end = parse_time(dig(r.raw, "status", "notAfter"))
        if r.kind != "Certificate" or not end or not now:
            continue
        renewal = parse_time(r.status.get("renewalTime"))
        if end <= now:
            yield Finding("CRT001", CRITICAL, "Certificate has expired", r.ref,
                          [f"expired {end:%Y-%m-%d %H:%M} UTC", f"bundle time {now:%Y-%m-%d %H:%M} UTC"],
                          "Check why cert-manager did not renew it, then restart the pods that use its secret.",
                          [r.source], ISSUES_DOC,
                          topic="certificate", resource=r)
        elif (end - now).days < EXPIRY_DAYS and (renewal is None or renewal < now):
            yield Finding("CRT001", WARNING, "Certificate expires soon and has not been renewed", r.ref,
                          [f"expires {end:%Y-%m-%d %H:%M} UTC"], "Check the cert-manager log and the issuer.",
                          [r.source], ISSUES_DOC)


@check("WBH001", "Admission webhooks have a CA bundle", "ValidatingWebhookConfiguration")
def webhooks(bundle: Bundle) -> Iterator[Finding]:
    for w in bundle.of("ValidatingWebhookConfiguration"):
        empty = [str(h.get("name")) for h in dicts(w.raw.get("webhooks"))
                 if "f5" in str(h.get("name")) and not dig(h, "clientConfig", "caBundle")]
        if empty:
            yield Finding("WBH001", CRITICAL, "F5 webhook has no CA bundle", w.ref, ["webhooks: " + ", ".join(empty)],
                          "F5 resources will be rejected. Check the cert-manager.io/inject-ca-from annotation and the "
                          "cert-manager cainjector pod.", [w.source], ISSUES_DOC,
                          topic="webhook-ca", resource=w)
