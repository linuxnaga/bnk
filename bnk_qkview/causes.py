"""Link findings to the finding that probably caused them.

Each rule names cause topics, effect topics and a test for one pair. A link is
"direct" when the data ties the two objects together, for example a pod that
mounts the unbound claim. Otherwise it is "likely": the two usually go
together in BNK, but nothing in the bundle proves it for this case.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

from .checks.config import license_active
from .logrules import component_of
from .model import SEVERITIES, WARNING, Bundle, Finding, Link, Resource, dicts, dig

DIRECT, LIKELY = True, False
Test = Callable[[Bundle, Finding, Finding], Optional[bool]]

# "missing" is not here: that pod may simply not have been collected, so it explains nothing.
POD_DOWN = ("crash", "oom", "image", "container-config", "unscheduled", "failed", "stuck")
POD_ANY = POD_DOWN + ("not-ready", "restarts")
CONDITIONS = ("condition-accepted", "condition-programmed", "condition-ready", "condition-resolvedrefs",
              "condition-reconciled")
LICENSE = ("license", "license-status", "log-LOG010", "log-LOG011", "log-LOG012", "log-LOG026")


@dataclass(frozen=True)
class CauseRule:
    causes: FrozenSet[str]
    effects: FrozenSet[str]
    test: Test
    why: str


def component(f: Finding) -> str:
    return f.component or (component_of(f.resource.name) if f.resource else "")


def _pod(bundle: Bundle, f: Finding) -> Optional[Resource]:
    """The full pod behind a finding or event, when the bundle has it."""
    r = f.resource
    if r is None or r.kind not in ("Pod", "PodRow"):
        return None
    return bundle.find("Pod", r.namespace, r.name) or r


def _same(a: Optional[Resource], b: Optional[Resource]) -> bool:
    def kind(r: Resource) -> str:
        return "Pod" if r.kind == "PodRow" else r.kind
    return bool(a and b and (kind(a), a.namespace, a.name) == (kind(b), b.namespace, b.name))


def _text(f: Finding) -> str:
    return " ".join(f.evidence).lower()


def _volumes(pod: Optional[Resource]) -> List[Dict[str, Any]]:
    return dicts(pod.spec.get("volumes")) if pod else []


# --- tests for one (cause, effect) pair -------------------------------------


def same_object(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return DIRECT if _same(c.resource, e.resource) else None


def on_node(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    pod = _pod(b, e)
    return DIRECT if pod and c.resource and pod.spec.get("nodeName") == c.resource.name else None


def tmm_on_node(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return on_node(b, c, e) if component(e) == "tmm" else None


def signed_by(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    issuer = dig(e.resource.raw, "spec", "issuerRef") if e.resource else None
    if not c.resource or not isinstance(issuer, dict) or issuer.get("name") != c.resource.name:
        return None
    if issuer.get("kind", "Issuer") != c.resource.kind:
        return None
    return DIRECT if c.resource.kind == "ClusterIssuer" or c.resource.namespace == e.resource.namespace else None


def needs_secret(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    """The certificate's Secret is mounted by the pod, or named in its event."""
    if not c.resource or not e.resource or c.resource.namespace != e.resource.namespace:
        return None
    secret = c.resource.spec.get("secretName")
    if not secret:
        return None
    names = {dig(v, "secret", "secretName") for v in _volumes(_pod(b, e))}
    names |= {dig(s, "secret", "name") for v in _volumes(_pod(b, e)) for s in dicts(dig(v, "projected", "sources"))}
    named = f'"{secret}"'.lower() in _text(e)
    if e.topic == "event":
        return DIRECT if named else None
    return DIRECT if named or secret in names else None


def uses_claim(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    if not c.resource or not e.resource or c.resource.namespace != e.resource.namespace:
        return None
    names = {dig(v, "persistentVolumeClaim", "claimName") for v in _volumes(_pod(b, e))}
    return DIRECT if c.resource.name in names else None


def same_class(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    name = c.resource.spec.get("storageClassName") if c.resource else None
    return DIRECT if name and e.resource and e.resource.spec.get("storageClassName") == name else None


def owned_pod(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    """The pod belongs to the workload, by its owner or by its generated name."""
    pod, workload = _pod(b, c), e.resource
    if not pod or not workload or pod.namespace != workload.namespace:
        return None
    for owner in dicts(dig(pod.raw, "metadata", "ownerReferences")):
        name = str(owner.get("name"))
        if owner.get("kind") == workload.kind and name == workload.name:
            return DIRECT
        if owner.get("kind") == "ReplicaSet" and workload.kind == "Deployment" and name.rpartition("-")[0] == workload.name:
            return DIRECT
    if dicts(dig(pod.raw, "metadata", "ownerReferences")):
        return None
    return LIKELY if pod.name.startswith(workload.name + "-") else None


def mentions(*words: str) -> Test:
    def test(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
        return LIKELY if component(e) in ("tmm", "") and any(w in _text(e) for w in words) else None
    return test


def parts(cause: str = "", effect: str = "") -> Test:
    """Both findings are about the given components. An empty name accepts any."""
    def test(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
        return LIKELY if (not cause or component(c) == cause) and (not effect or component(e) == effect) else None
    return test


def same_component(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if component(c) and component(c) == component(e) else None


def core_of(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if component(c) and component(c) in {component_of(s) for s in e.sources} else None


def tmm_eligible(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if component(e) == "tmm" and (e.topic != "unscheduled" or "selector" in _text(e) or "affinity" in _text(e)) else None


def webhook_error(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if c.resource and "webhook" in (c.resource.name + str(c.resource.spec.get("secretName"))).lower() else None


def tls_error(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if c.severity != WARNING else None


def sandbox(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if component(c) in ("multus", "sriov") and "failedcreatepodsandbox" in e.title.lower() else None


def pod_event(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    if e.title.endswith((": FailedMount", ": FailedCreatePodSandBox", ": FailedAttachVolume")):
        return None  # these explain the pod, not the other way round
    return same_object(b, c, e)


def blocking_event(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return same_object(b, c, e) if not pod_event(b, c, e) else None


def attached_route(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    if not c.resource or not e.resource:
        return None
    return DIRECT if any(p.get("name") == c.resource.name and (p.get("namespace") or e.resource.namespace) == c.resource.namespace
                         for p in dicts(e.resource.spec.get("parentRefs"))) else None


def not_gateway_class(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    """Programmed means "sent to TMM" for these kinds only."""
    kind = e.resource.kind if e.resource else ""
    return LIKELY if kind == "Gateway" or kind.startswith("F5") else None


def tmm_to_config(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return not_gateway_class(b, c, e) if component(c) == "tmm" else None


def unlicensed(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    """An old log line, or a license that expires soon, must not take the blame."""
    if c.severity == WARNING or any(license_active(r) for r in b.of("License")):
        return None
    if e.topic == "not-ready":
        return LIKELY if component(e) == "tmm" else None
    return not_gateway_class(b, c, e)


def instance_pod(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if e.resource and e.resource.kind in ("CNEInstance", "BnkGatewayClass") else None


def kinds(*names: str) -> Test:
    def test(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
        return LIKELY if e.resource and e.resource.kind in names else None
    return test


def tmm_sandbox(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    return LIKELY if component(e) == "tmm" and "failedcreatepodsandbox" in e.title.lower() else None


def global_routing(b: Bundle, c: Finding, e: Finding) -> Optional[bool]:
    if c.severity == WARNING or not c.resource or not e.resource:
        return None
    return DIRECT if (c.resource.kind, e.resource.kind) == ("GlobalRoutingConfig", "RoutingConfig") else None


def _rule(causes, effects, test: Test, why: str) -> CauseRule:
    as_set = lambda v: frozenset((v,) if isinstance(v, str) else v)  # noqa: E731
    return CauseRule(as_set(causes), as_set(effects), test, why)


# Direct links win over likely ones. After that, earlier rules win.
RULES: Tuple[CauseRule, ...] = (
    _rule("issuer", "certificate", signed_by, "this issuer signs the certificate"),
    _rule("certificate", ("event", "stuck", "container-config"), needs_secret, "the pod needs this certificate's Secret"),
    _rule("webhook-ca", "log-LOG003", parts(), "calls to a webhook without a CA bundle fail"),
    _rule(("certificate", "issuer"), "webhook-ca", webhook_error, "the CA bundle comes from this certificate"),
    _rule("certificate", "log-LOG003", webhook_error, "the webhook uses this certificate"),
    _rule("certificate", ("log-LOG003", "log-LOG004"), tls_error, "a bad certificate causes TLS errors"),
    _rule("storage-class", "pvc", same_class, "the claim asks for the missing storage class"),
    _rule("pvc", ("unscheduled", "stuck", "event"), uses_claim, "the pod mounts this claim"),
    _rule("node-down", ("not-ready", "failed", "stuck", "event"), on_node, "the pod is on this node"),
    _rule("node-down", "event", same_object, "the event is about this node"),
    _rule("node-pressure", ("failed", "event"), on_node, "the pod is on this node"),
    _rule("node-pressure", "event", same_object, "the event is about this node"),
    _rule("tmm-label", ("unscheduled", "missing", "replicas"), tmm_eligible, "TMM only runs on labelled nodes"),
    _rule("hugepages", "crash", tmm_on_node, "TMM needs hugepages on its node"),
    _rule(("hugepages", "log-LOG023"), "unscheduled", mentions("hugepages"), "the scheduler asks for hugepages"),
    _rule("sriov", ("unscheduled",), mentions("nvidia.com/", "sriov"), "the scheduler asks for these devices"),
    _rule("sriov", "crash", tmm_on_node, "TMM needs these devices on its node"),
    _rule("event", ("stuck", "container-config"), blocking_event, "the event says what the pod waits for"),
    _rule("attachment", ("unscheduled", "stuck", "crash"), parts(effect="tmm"), "TMM needs its network attachments"),
    _rule("attachment", "event", tmm_sandbox, "TMM needs its network attachments"),
    _rule("static-route", "log-LOG002", parts(effect="tmm"), "TMM cannot resolve this route"),
    _rule("license-settings", ("license", "license-status", "log-LOG011", "log-LOG026"), parts(), "CWC cannot license with these settings"),
    _rule(("reference", "mode", "static-route"), CONDITIONS, same_object, "the resource cannot work as it is written"),
    _rule("feature-firewallACL", CONDITIONS, kinds("F5BigFwPolicy", "F5BigFwRulelist", "SecPolicy", "BNKSecPolicy"),
          "the firewall is off"),
    _rule("feature-dynamicRouting", CONDITIONS, kinds("GlobalRoutingConfig", "RoutingConfig"), "dynamic routing is off"),
    _rule("maintenance", ("condition-reconciled", "condition-available", "mixed-images"), parts(), "the operator repairs nothing in this mode"),
    _rule("reference", CONDITIONS, global_routing, "tenant routing waits for the global routing"),
    _rule("log-LOG001", ("crash", "restarts"), parts(effect="tmm"), "TMM stops when it cannot bind its driver"),
    _rule("log-LOG006", ("crash", "stuck"), parts(effect="multus"), "multus cannot install its shim"),
    _rule("log-LOG022", ("crash", "restarts"), same_component, "the log shows this component crashing"),
    _rule("crash", "event", sandbox, "this pod sets up the pod network"),
    _rule(("crash", "oom", "log-LOG022"), "core", core_of, "a crash leaves a core file"),
    _rule("oom", "log-LOG021", parts(), "the kernel logs each out-of-memory kill"),
    _rule(POD_ANY, "event", pod_event, "the event is about this pod"),
    _rule(POD_ANY, "replicas", owned_pod, "the pod belongs to this workload"),
    _rule(POD_DOWN, "condition-available", instance_pod, "the instance needs all its pods"),
    _rule(POD_DOWN, ("license", "log-LOG012"), parts(cause="cwc"), "CWC does the licensing"),
    _rule(("license-status", "log-LOG010", "log-LOG011", "log-LOG012", "log-LOG026"), "license", parts(), "this is why the license is not active"),
    _rule(("log-LOG010", "log-LOG011", "log-LOG026"), "license-status", parts(), "this is what CWC reports"),
    _rule(POD_DOWN, "log-LOG014", parts(cause="rabbitmq"), "RabbitMQ is down"),
    _rule(LICENSE, "not-ready", unlicensed, "TMM stays in standby without a license"),
    _rule("log-LOG024", ("crash", "restarts"), same_component, "the container stops when its port is taken"),
    _rule(POD_DOWN, ("log-LOG020", "log-LOG025"), parts(cause="tmm"), "the controller cannot reach a TMM that is down"),
    _rule(POD_DOWN, "condition-programmed", tmm_to_config, "configuration needs a running TMM"),
    _rule("log-LOG025", "condition-programmed", not_gateway_class, "the configuration did not reach TMM"),
    _rule(LICENSE, "condition-programmed", unlicensed, "nothing is programmed without a license"),
    _rule("gateway-class", ("condition-accepted", "condition-programmed"), same_object, "the Gateway has no valid class"),
    _rule("route-parent", ("condition-accepted", "condition-resolvedrefs"), same_object, "the route has no Gateway"),
    _rule("route-backend", ("condition-resolvedrefs", "condition-accepted"), same_object, "the route has no working Service"),
    _rule(("condition-accepted", "condition-programmed", "gateway-class"),
          ("condition-accepted", "condition-programmed", "condition-ready"), attached_route, "the route attaches to this Gateway"),
    _rule("snatpool-missing", ("condition-accepted", "condition-programmed", "condition-ready"), same_object,
          "the egress has no SNAT pool"),
    _rule("vlan", ("condition-accepted", "condition-programmed", "condition-ready"), same_object, "the VLAN settings are wrong"),
)


def link(bundle: Bundle, findings: List[Finding]) -> None:
    """Fill in `links` on every finding which another one explains."""
    by_topic: Dict[str, List[Finding]] = {}
    for f in findings:
        by_topic.setdefault(f.topic, []).append(f)
    found: Dict[int, List[Link]] = {}
    for f in findings:
        for effect in f.explains:
            found.setdefault(id(effect), []).append(Link(f, "the symptom and the release fit this known issue", LIKELY))
    for rule in RULES:
        for topic in rule.effects:
            for effect in by_topic.get(topic, ()):
                links = found.setdefault(id(effect), [])
                for name in sorted(rule.causes):
                    for cause in by_topic.get(name, ()):
                        if cause is effect or any(x.cause is cause for x in links):
                            continue
                        strength = rule.test(bundle, cause, effect)
                        if strength is not None:
                            links.append(Link(cause, rule.why, strength))
    for f in findings:
        # A cycle would leave a group of findings with no root, so none is allowed to form.
        for candidate in sorted(found.get(id(f), ()), key=lambda x: not x.direct):
            if not _explains(f, candidate.cause):
                f.links.append(candidate)


def _explains(f: Finding, other: Finding) -> bool:
    """True when f is already a cause, near or far, of the other finding."""
    todo, seen = [other], set()
    while todo:
        at = todo.pop()
        if at is f:
            return True
        if id(at) not in seen:
            seen.add(id(at))
            todo += [x.cause for x in at.links]
    return False


@dataclass
class Node:
    finding: Finding
    children: List["Node"]

    def all(self) -> List[Finding]:
        return [self.finding] + [f for c in self.children for f in c.all()]

    @property
    def severity(self) -> str:
        """The worst severity in the group, so a mild cause of a bad effect ranks high."""
        return min((f.severity for f in self.all()), key=SEVERITIES.index)


def tree(findings: List[Finding]) -> List[Node]:
    """Findings under their best cause: the worst group first, then the one that explains most."""
    nodes = {id(f): Node(f, []) for f in findings}
    roots = []
    for f in findings:
        parent = nodes.get(id(f.cause)) if f.cause else None
        (parent.children if parent else roots).append(nodes[id(f)])
    return sorted(roots, key=lambda n: (SEVERITIES.index(n.severity), -len(n.all())))
