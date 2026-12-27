"""Pods, controllers and events."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Any, Dict, Iterator, List, Tuple

from ..logrules import DOCS, INSTALL_DOC, ISSUES_DOC, component_of
from ..model import CRITICAL, INFO, WARNING, Bundle, Finding, Resource, as_int, clean, dicts, dig, parse_time
from ..modes import DPU, HOST, detect, feature_on
from . import check

_IMAGE = {"ImagePullBackOff", "ErrImagePull", "InvalidImageName", "ErrImageNeverPull"}
_CONFIG = {"CreateContainerConfigError", "CreateContainerError", "RunContainerError"}
_TMM_ENV = ("TMM_GENERIC_SOCKET_DRIVER", "TMM_MAPRES_ADDL_VETHS_ON_DP")
RESTARTS = 5


def in_scope(r: Resource) -> bool:
    """BNK itself and the platform services it relies on, not customer applications."""
    return bool(component_of(r.name)) or r.namespace.startswith("f5-") or r.name.startswith("f5-")


def pods(bundle: Bundle) -> List[Resource]:
    return [p for p in bundle.of("Pod") if in_scope(p)]


def rows(bundle: Bundle) -> List[Resource]:
    return [p for p in bundle.of("PodRow") if in_scope(p)]


def _containers(pod: Resource) -> List[Dict[str, Any]]:
    return dicts(pod.status.get("initContainerStatuses")) + dicts(pod.status.get("containerStatuses"))


def _pod(row: Resource) -> str:
    return row.ref.replace("PodRow", "Pod")


def _terminated(container: Dict[str, Any]) -> Dict[str, Any]:
    return dig(container, "state", "terminated") or dig(container, "lastState", "terminated") or {}


def _crash_fix(bundle: Bundle, pod: Resource) -> str:
    component = component_of(pod.name)
    if component == "tmm":
        fix = ("Read the previous log of the f5-tmm container, then verify hugepages, the vfio_pci module and "
               "the SR-IOV resources on the node.")
        env = {str(e.get("name")) for c in dicts(pod.spec.get("containers")) for e in dicts(c.get("env"))}
        found = [v for v in _TMM_ENV if v in env]
        if found and detect(bundle).platform != HOST:  # F5's host install sets them on purpose
            fix += f" This pod sets {' and '.join(found)}, which F5 says to remove on DPU installs when TMM crashes."
        return fix
    if component == "multus":
        return ("If the log says 'Text file busy', delete /opt/cni/bin/multus-shim on the node and delete the pod. "
                "If it is OOMKilled, raise the kube-multus-ds memory limit to 256Mi.")
    return "Read the previous log of this container for the error it stopped on."


@check("POD001", "Containers that cannot start", "Pod", "PodRow")
def cannot_start(bundle: Bundle) -> Iterator[Finding]:
    for pod in pods(bundle):
        for c in _containers(pod):
            reason = str(dig(c, "state", "waiting", "reason", default=""))
            message = clean(dig(c, "state", "waiting", "message", default=""))
            if reason == "CrashLoopBackOff":
                last = _terminated(c)
                if last.get("reason") == "OOMKilled":
                    continue  # POD002 says it better
                topic, title, fix = "crash", "Container is in a crash loop", _crash_fix(bundle, pod)
                message = f"last exit code {last.get('exitCode', '?')} ({last.get('reason', 'unknown reason')})"
            elif reason in _IMAGE:
                topic, title = "image", "Container image cannot be pulled"
                fix = ("Check that the image pull secret (far-pull-secret by default) exists in this namespace and "
                       "is still valid, and that the node can reach the registry.")
            elif reason in _CONFIG:
                topic, title = "container-config", "Container cannot be created"
                fix = "The message names the missing Secret, ConfigMap or setting. Create or correct it."
            else:
                continue
            yield Finding("POD001", CRITICAL, title, f"{pod.ref}, container {c.get('name', '?')}",
                          [f"{reason}: {message}".rstrip(": "), f"restarts: {as_int(c.get('restartCount'))}"],
                          fix, [pod.source], INSTALL_DOC,
                          topic=topic, resource=pod)
    for row in rows(bundle):
        state = str(row.raw["state"])
        if re.search(r"CrashLoopBackOff|ImagePull|CreateContainer|RunContainer|InvalidImage|OOMKilled|Error", state):
            yield Finding("POD001", CRITICAL, "Pod is failing", _pod(row),
                          [f"status {state}, ready {row.raw['ready']}/{row.raw['total']}, restarts {row.raw['restarts']}"],
                          _crash_fix(bundle, row), [row.source], INSTALL_DOC,
                          topic="crash", resource=row)


@check("POD002", "Containers killed for running out of memory", "Pod")
def oom(bundle: Bundle) -> Iterator[Finding]:
    for pod in pods(bundle):
        for c in _containers(pod):
            last = _terminated(c)
            if last.get("reason") != "OOMKilled":
                continue
            limit = next((dig(s, "resources", "limits", "memory") for key in ("initContainers", "containers")
                          for s in dicts(pod.spec.get(key)) if s.get("name") == c.get("name")), None)
            fix = _crash_fix(bundle, pod) if component_of(pod.name) in ("tmm", "multus") else (
                "Raise this container's memory limit, then watch whether its use keeps growing.")
            yield Finding("POD002", CRITICAL, "Container was OOMKilled", f"{pod.ref}, container {c.get('name', '?')}",
                          [f"finished at {last.get('finishedAt', '?')}", f"memory limit: {limit or 'not set'}",
                           f"restarts: {as_int(c.get('restartCount'))}"], fix, [pod.source], ISSUES_DOC,
                          topic="oom", resource=pod)


@check("POD003", "Pods that cannot be scheduled", "Pod", "PodRow")
def unscheduled(bundle: Bundle) -> Iterator[Finding]:
    for pod in pods(bundle):
        for cond in dicts(pod.status.get("conditions")):
            if cond.get("type") != "PodScheduled" or cond.get("status") != "False":
                continue
            message = str(cond.get("message") or "")
            hints = []
            low = message.lower()
            if "hugepages" in low:
                hints.append("Reserve more 2 MiB hugepages on the TMM nodes and restart the kubelet.")
            if "nvidia.com/" in low or "sriov" in low or "openshift.io/" in low:
                hints.append("The SR-IOV device plugin is not offering the interfaces that TMM asks for. Check its "
                             "pod and its configuration map.")
            if "selector" in low or "affinity" in low:
                hints.append("No node has the labels the pod asks for. TMM nodes need " + {
                    HOST: "app=f5-tmm.", DPU: "f5-tmm=true."}.get(
                        detect(bundle).platform or "", "app=f5-tmm on host installs, or f5-tmm=true on DPU installs."))
            if "taint" in low:
                hints.append("A node taint blocks the pod. Add a toleration or remove the taint.")
            if "persistentvolumeclaim" in low:
                hints.append("A volume claim is not bound. Check the storage class.")
            if "insufficient cpu" in low or "insufficient memory" in low:
                hints.append("The nodes are short of CPU or memory. Free some, or choose a smaller deploymentSize.")
            yield Finding("POD003", CRITICAL, "Pod cannot be scheduled", pod.ref, [clean(message, 600)],
                          " ".join(hints) or "The scheduler's message says which requirement no node meets.",
                          [pod.source], INSTALL_DOC,
                          topic="unscheduled", resource=pod)
    for row in rows(bundle):
        if row.raw["state"] == "Pending":
            yield Finding("POD003", WARNING, "Pod is Pending", _pod(row), ["the bundle holds only its table row"],
                          "Collect the pod's description or events to see what it is waiting for.", [row.source],
                          INSTALL_DOC,
                          topic="unscheduled", resource=row)


@check("POD004", "Pods that are running but not ready", "Pod", "PodRow")
def not_ready(bundle: Bundle) -> Iterator[Finding]:
    for pod in pods(bundle):
        phase = pod.status.get("phase")
        if phase == "Failed":
            yield Finding("POD004", WARNING, "Pod has failed", pod.ref,
                          [clean(f"{pod.status.get('reason', '')} {pod.status.get('message', '')}").strip() or "phase Failed"],
                          "An evicted pod is safe to delete once its replacement runs. Otherwise read its log.",
                          [pod.source],
                          topic="failed", resource=pod)
        elif phase == "Running":
            bad = [str(c.get("name")) for c in dicts(pod.status.get("containerStatuses"))
                   if c.get("ready") is False and not dig(c, "state", "waiting", "reason")]
            if bad:
                yield Finding("POD004", WARNING, "Pod is running but not ready", pod.ref,
                              ["not ready: " + ", ".join(bad)],
                              "The container runs but fails its readiness probe. Read its log. TMM and VLANs stay "
                              "unready until the cluster is licensed.", [pod.source], INSTALL_DOC,
                              topic="not-ready", resource=pod)
    for row in rows(bundle):
        if row.raw["state"] == "Running" and row.raw["ready"] < row.raw["total"]:
            yield Finding("POD004", WARNING, "Pod is running but not ready", _pod(row),
                          [f"ready {row.raw['ready']}/{row.raw['total']}"], "Read the logs of its containers.",
                          [row.source], INSTALL_DOC,
                          topic="not-ready", resource=row)


STUCK_AFTER = timedelta(minutes=5)


@check("POD006", "Pods that are stuck while starting", "Pod")
def stuck(bundle: Bundle) -> Iterator[Finding]:
    now = bundle.latest
    for pod in pods(bundle):
        created = parse_time(dig(pod.raw, "metadata", "creationTimestamp"))
        if pod.status.get("phase") != "Pending" or not created or not now or now - created < STUCK_AFTER:
            continue
        waiting = [str(c.get("name")) for c in _containers(pod)
                   if dig(c, "state", "waiting", "reason") == "ContainerCreating"]
        if waiting:
            yield Finding("POD006", CRITICAL, "Pod is stuck while starting", pod.ref,
                          [f"created {created:%Y-%m-%d %H:%M:%S} UTC and still ContainerCreating at "
                           f"{now:%Y-%m-%d %H:%M:%S} UTC", "waiting: " + ", ".join(waiting)],
                          "The node is waiting for a volume, a Secret or the pod network. The pod's events say which.",
                          [pod.source], ISSUES_DOC, topic="stuck", resource=pod)


@check("POD005", "Containers that restart often", "Pod", "PodRow")
def restarts(bundle: Bundle) -> Iterator[Finding]:
    fix = "Read the previous log of this container to see why it stopped."
    for pod in pods(bundle):
        for c in _containers(pod):
            count, last = as_int(c.get("restartCount")), _terminated(c)
            waiting = dig(c, "state", "waiting", "reason")
            if count >= RESTARTS and waiting != "CrashLoopBackOff" and last.get("reason") != "OOMKilled":
                yield Finding("POD005", WARNING, "Container has restarted many times",
                              f"{pod.ref}, container {c.get('name', '?')}",
                              [f"restarts: {count}", f"last exit: {last.get('reason', '?')}, code "
                               f"{last.get('exitCode', '?')}, at {last.get('finishedAt', '?')}"], fix, [pod.source],
                              topic="restarts", resource=pod)
    for row in rows(bundle):
        if row.raw["restarts"] >= RESTARTS and row.raw["state"] == "Running":
            yield Finding("POD005", WARNING, "Pod has restarted many times", _pod(row),
                          [f"restarts: {row.raw['restarts']}"], fix, [row.source],
                          topic="restarts", resource=row)


# Components that every documented install has. The rest depend on options.
_EXPECTED = (
    ("tmm", CRITICAL, "TMM carries all traffic."),
    ("controller", CRITICAL, "The CNE controller sends configuration to TMM."),
    ("cwc", CRITICAL, "The cluster-wide controller handles licensing."),
    ("dssm", WARNING, "dSSM stores persistence and session state."),
    ("rabbitmq", WARNING, "RabbitMQ links the control plane components."),
)


@check("CMP001", "Core BNK components are present", "Pod", "PodRow")
def components(bundle: Bundle) -> Iterator[Finding]:
    present = {component_of(p.name) for p in pods(bundle) + rows(bundle)}
    instances = bundle.of("CNEInstance")
    expected = list(_EXPECTED)
    if instances:
        expected.append(("flo", WARNING, "The lifecycle operator installs and repairs the CNEInstance."))
    if any(feature_on(c, "firewallACL") for c in instances):
        expected.append(("afm", CRITICAL, "The firewall is on in the CNEInstance, and it needs this pod."))
    for name, severity, why in expected:
        if name not in present:
            yield Finding("CMP001", severity, f"No {name} pod in the bundle", name, [why],
                          "Either it is not running or the qkview was limited to some pods or namespaces. Check which "
                          "applies before acting on this.", [], INSTALL_DOC,
                          topic="missing", component=name)


@check("WRK001", "Workloads have all their replicas", "Deployment", "StatefulSet", "DaemonSet")
def replicas(bundle: Bundle) -> Iterator[Finding]:
    for w in bundle.of("Deployment", "StatefulSet", "DaemonSet"):
        if not in_scope(w):
            continue
        if w.kind == "DaemonSet":
            want, have = as_int(w.status.get("desiredNumberScheduled")), as_int(w.status.get("numberReady"))
            if want == 0 and w.status and component_of(w.name) == "tmm":
                yield Finding("WRK001", CRITICAL, "No node is eligible to run TMM", w.ref, ["desired pods: 0"],
                              "No node matches the DaemonSet's node selector. Label the TMM nodes.", [w.source],
                              DOCS + "install/bnk-host-self-managed-flo/prepare-your-computer-and-cluster/label-tmm-nodes.html",
                              topic="replicas", resource=w)
        elif not w.status:
            continue
        else:
            want = as_int(w.spec.get("replicas", 1))
            have = as_int(w.status.get("readyReplicas"))
        if have < want:
            yield Finding("WRK001", CRITICAL if have == 0 else WARNING, "Workload is short of replicas", w.ref,
                          [f"{have} of {want} ready"], "See the findings for its pods.", [w.source], INSTALL_DOC,
                          topic="replicas", resource=w)


@check("EVT001", "Warning events", "Event")
def events(bundle: Bundle) -> Iterator[Finding]:
    groups: Dict[Tuple[str, str], List[Resource]] = defaultdict(list)
    targets: Dict[str, Resource] = {}
    for e in bundle.of("Event"):
        obj = e.raw.get("involvedObject") or e.raw.get("regarding") or {}
        target = Resource(str(dig(obj, "kind", default="?")),
                          {"metadata": {"name": dig(obj, "name", default="?"), "namespace": dig(obj, "namespace", default="")}},
                          e.source)
        if e.raw.get("type") == "Warning" and (in_scope(target) or target.kind == "Node"):
            groups[(str(e.raw.get("reason") or "?"), target.ref)].append(e)
            targets[target.ref] = target
    advice = {
        "FailedMount": (CRITICAL, "A pod is waiting for a volume. If a tls-* secret is not found, check cert-manager, "
                                  "the ClusterIssuer and the Certificate resources."),
        "FailedCreatePodSandBox": (CRITICAL, "The pod network could not be set up. Check multus, the network "
                                             "attachment definitions and the SR-IOV device plugin."),
    }
    already = {"FailedScheduling", "BackOff", "Failed"}  # covered by the POD checks
    has_pods = bool(bundle.of("Pod"))
    for (reason, ref), items in sorted(groups.items()):
        if reason in already and has_pods:
            continue
        target = targets[ref]
        severity, fix = advice.get(reason, (INFO, "Read this next to the other findings for the same object."))
        latest = max(items, key=lambda e: str(e.raw.get("lastTimestamp") or e.raw.get("eventTime") or ""))
        count = sum(max(as_int(e.raw.get("count")), 1) for e in items)
        yield Finding("EVT001", severity, f"Warning event: {clean(reason, 60)}", ref,
                      [clean(latest.raw.get("message") or latest.raw.get("note") or ""),
                       f"seen {count} times, last at {latest.raw.get('lastTimestamp') or latest.raw.get('eventTime') or '?'}"],
                      fix, [latest.source], ISSUES_DOC if reason in advice else "",
                      topic="event", resource=target)


@check("COR001", "Core dumps")
def cores(bundle: Bundle) -> Iterator[Finding]:
    found = [f for f in bundle.files if f.category == "core"]
    if found:
        yield Finding("COR001", CRITICAL, "The bundle holds core dumps", f"{len(found)} files",
                      [f"{clean(f.path)} ({f.size:,} bytes)" for f in found[:10]],
                      "A BNK process crashed. Send the qkview to F5 Support, who can read core files.",
                      [f.path for f in found[:10]], INSTALL_DOC,
                      topic="core")
