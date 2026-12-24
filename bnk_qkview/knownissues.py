"""Match a bundle against known issues that F5 has published.

Only issues with a symptom that a qkview can show are here. A match means that
the release and the symptom fit. It does not prove that the issue is the cause.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from . import releases
from .checks import CheckResult
from .checks.workloads import pods
from .logrules import component_of
from .model import WARNING, Bundle, Finding, Resource, as_list, clean, dicts, dig
from .releases import Release

R240, R241, R242, R243, R234 = (2, 4, 0), (2, 4, 1), (2, 4, 2), (2, 4, 3), (2, 3, 4)
ALL_24 = (R240, R241, R242, R243)

# What a matcher found: the evidence, the findings it explains, and the resource, if one is concerned.
Match = Tuple[List[str], List[Finding], Optional[Resource]]
Matcher = Callable[[Bundle, List[Finding]], List[Match]]


@dataclass(frozen=True)
class KnownIssue:
    id: str
    title: str
    match: Matcher
    workaround: str
    listed: Tuple[Release, ...] = ()  # releases whose notes list it as a known issue
    fixed: Optional[Release] = None  # or the release that fixed it
    upgrade: Optional[Release] = None  # or it hits earlier releases when they are upgraded to this one

    def affects(self, release: Release) -> bool:
        if release in self.listed:
            return True
        limit = self.fixed or self.upgrade
        return limit is not None and release < limit

    def why(self, release: Optional[Release]) -> str:
        if release is None:
            return "the BNK release is not known, so check that yours is affected"
        if release in self.listed:
            return f"F5 lists it for BNK {releases.show(release)}"
        if self.upgrade:
            return f"it applies when BNK {releases.show(release)} is upgraded to {releases.show(self.upgrade)} or later"
        return f"F5 fixed it in BNK {releases.show(self.fixed)}, and this is {releases.show(release)}"

    @property
    def doc(self) -> str:
        return releases.notes(self.fixed or max(self.listed))


def _text(pattern: str, *topics: str, title: str = "") -> Matcher:
    """The words appear in the evidence of a finding about one of these topics."""
    wanted = re.compile(pattern, re.I)

    def match(bundle: Bundle, findings: List[Finding]) -> List[Match]:
        hits = [f for f in findings if f.topic in topics and (not title or title in f.title)
                and any(wanted.search(e) for e in f.evidence)]
        lines = [next(e for e in f.evidence if wanted.search(e)) for f in hits]
        return [(lines[:3], hits, None)] if hits else []
    return match


def _shared_claim(bundle: Bundle, findings: List[Finding]) -> List[Match]:
    out = []
    for claim in bundle.of("PersistentVolumeClaim"):
        if [str(m) for m in as_list(claim.spec.get("accessModes"))] != ["ReadWriteOnce"]:
            continue
        users = [p for p in pods(bundle) if component_of(p.name) == "tmm" and p.namespace == claim.namespace
                 and any(dig(v, "persistentVolumeClaim", "claimName") == claim.name for v in dicts(p.spec.get("volumes")))]
        waiting = {p.ref for p in users if p.status.get("phase") == "Pending"}
        if len(users) > 1 and waiting:
            hits = [f for f in findings if f.resource and f.resource.ref in waiting]
            out.append(([f"{claim.ref} is ReadWriteOnce and {len(users)} TMM pods mount it, {len(waiting)} of them Pending"],
                        hits, claim))
    return out


def _backoff(ready: bool) -> Matcher:
    """The issuer works again, but the certificate still waits after an earlier failure."""
    def match(bundle: Bundle, findings: List[Finding]) -> List[Match]:
        good = {(i.kind, i.namespace if i.kind == "Issuer" else "", i.name) for i in bundle.of("ClusterIssuer", "Issuer")
                if _condition(i, "Ready") == "True"}
        out = []
        for c in bundle.of("Certificate"):
            ref = dig(c.raw, "spec", "issuerRef", default={})
            kind = dig(ref, "kind", default="Issuer")
            key = (kind, c.namespace if kind == "Issuer" else "", dig(ref, "name"))
            if not c.status.get("lastFailureTime") or key not in good or _condition(c, "Issuing") == "True":
                continue
            if (_condition(c, "Ready") == "True") == ready:
                hits = [f for f in findings if f.topic == "certificate" and f.resource is c]
                out.append(([f"{c.ref}: last failure at {c.status['lastFailureTime']}, "
                             f"{c.status.get('failedIssuanceAttempts', '?')} failed attempts, and its issuer is Ready now"],
                            hits, c))
        return out
    return match


def _condition(r: Resource, name: str) -> str:
    return next((str(c.get("status")) for c in dicts(r.status.get("conditions")) if c.get("type") == name), "")


def _gslb_crd(bundle: Bundle, findings: List[Finding]) -> List[Match]:
    crd = bundle.find("CustomResourceDefinition", "", "f5-big-gslb-instances.k8s.f5.com")
    if crd and "v1alpha1" in as_list(crd.status.get("storedVersions")):
        return [([f"{crd.ref}: storedVersions has v1alpha1"], [], crd)]
    return []


ISSUES = (
    KnownIssue("2569605", "License registration fails because of an expired certificate",
               _text(r"JWT verification failed", "license", "license-status", "log-LOG026", "log-LOG011"),
               "Put F5's JWKS file in a ConfigMap and name it in jwksConfigMapRef in the License resource. The release "
               "notes give the full steps, which include clearing the license Secret data and restarting CWC.",
               listed=(R241, R242, R243)),
    KnownIssue("2331381", "Resource status stays False after a TMM pod restarts",
               _text(r"Waiting for one or more dependent CRs", "condition-accepted", "condition-programmed", "condition-ready",
                     "condition-available", "condition-reconciled"),
               "F5 says traffic is not affected. Delete and apply the resources again to correct the status.",
               listed=ALL_24),
    KnownIssue("2284409", "Freed IP addresses are not given to gateways that failed",
               _text(r"exhausted|no (?:free|available) (?:ip|address)", "condition-programmed", "condition-accepted", title="Gateway"),
               "Free an address, then delete the failed Gateway and create it again.", listed=ALL_24 + (R234,)),
    KnownIssue("2483173", "The controller's debug endpoint and the TMM pod manager both use port 8080",
               _text(r"address already in use", "log-LOG024"),
               "Set controller.debug.port to a free port such as 6060, or turn off controller.f5ingressDebug.", fixed=R241),
    KnownIssue("2711637", "TMM pods share one ReadWriteOnce volume, so only the first can start", _shared_claim,
               "Upgrade to 2.4.3 or later.", fixed=R243),
    KnownIssue("2690861", "Slow IPv6 filter updates time out, and BGP peers stay down",
               _text(r"DeadlineExceeded|deadline exceeded", "log-LOG025"),
               "Upgrade to 2.4.3 or later. It affects large IPv6 configurations with watch_namespaces set.", fixed=R243),
    KnownIssue("2482985", "ScrapeTemplate status cannot be saved after observer pods are killed",
               _text(r"query timed out in expression evaluation", "log-LOG027", "condition-ready"),
               "Wait 10 to 15 minutes. Do not delete observer pods with --force.", listed=ALL_24),
    KnownIssue("2484001", "cert-manager does not issue a certificate after its issuer is fixed", _backoff(ready=False),
               "Wait for the retry delay of 1 to 32 hours to end, or force it: cmctl renew <CERTIFICATE> -n <NAMESPACE>.",
               listed=ALL_24),
    KnownIssue("2483861", "A certificate shows Ready while cert-manager waits to retry", _backoff(ready=True),
               "Traffic is not affected yet. Wait, or force it: cmctl renew <CERTIFICATE> -n <NAMESPACE>.", listed=ALL_24),
    KnownIssue("2471977", "An old GSLB CRD version blocks the upgrade to 2.4.0", _gslb_crd,
               "Before the upgrade, back up and delete GslbInstance resources, delete the CRD "
               "f5-big-gslb-instances.k8s.f5.com, upgrade, then create them again as v1.", listed=ALL_24, upgrade=R240),
)


def match(bundle: Bundle, findings: List[Finding]) -> Tuple[List[Finding], CheckResult]:
    release = releases.detect(bundle)
    out = []
    for issue in ISSUES:
        if release and not issue.affects(release):
            continue
        for evidence, explains, resource in issue.match(bundle, findings):
            out.append(Finding("KNI001", WARNING, f"Looks like F5 known issue {issue.id}: {issue.title}",
                               resource.ref if resource else (explains[0].subject if explains else ""),
                               [issue.why(release)] + [clean(e) for e in evidence], issue.workaround,
                               [resource.source] if resource else [], issue.doc,
                               topic="known-issue", resource=resource, explains=explains))
    return out, CheckResult("KNI001", "Known issues that F5 has published", "found" if out else "ok")
