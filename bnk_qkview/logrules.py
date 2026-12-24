"""Known log signatures, and how a file path maps to a BNK component."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Pattern, Tuple

from .model import CRITICAL, WARNING

DOCS = "https://clouddocs.f5.com/bigip-next-for-kubernetes/latest/"
INSTALL_DOC = DOCS + "troubleshooting/troubleshoot-your-installation.html"
ISSUES_DOC = DOCS + "troubleshooting/spk-troubleshooting.html"
CWC_LOG_DOC = "https://clouddocs.f5.com/cnfs/robin/latest/cnf-f5-spk-cwc-logmessages-list.html"
LICENSE_DOC = DOCS + "install/bnk-host-self-managed-flo/install/license-your-cluster-flo.html"

# Older and newer releases use different workload names, so both are listed.
_COMPONENTS = (
    ("cwc", r"f5-spk-cwc|spk-cwc|cluster-wide-controller|\bcwc\b"),
    ("flo", r"lifecycle-operator|f5-flo|\bflo\b"),
    ("controller", r"cne-controller|f5-?ingress"),
    ("dssm", r"dssm"),
    ("rabbitmq", r"rabbit"),
    ("fluentd", r"fluentd|\btoda\b"),
    ("coremond", r"coremond"),
    ("afm", r"f5-afm|\bafm\b"),
    ("crdconversion", r"crd-?conversion"),
    ("crd-installer", r"crd-installer"),
    ("downloader", r"f5-downloader"),
    ("ipam", r"ipam-ctlr|f5-ipam"),
    ("observer", r"f5-observer"),
    ("otel", r"otel-collector"),
    ("multus", r"multus"),
    ("sriov", r"sriov|sriovdp"),
    ("cert-manager", r"cert-manager"),
    ("tmm", r"\btmm\d*\b"),
)
_COMPONENT_RE = [(name, re.compile(pattern, re.I)) for name, pattern in _COMPONENTS]


def component_of(path: str) -> str:
    """The component named closest to the end of the path."""
    for part in reversed(path.replace("!", "/").replace("_", "/").split("/")):
        for name, pattern in _COMPONENT_RE:
            if pattern.search(part):
                return name
    return ""


@dataclass(frozen=True)
class LogRule:
    id: str
    severity: str
    title: str
    pattern: Pattern
    needle: Tuple[str, ...]  # one must be in the line, in lower case
    fix: str
    doc: str
    components: Tuple[str, ...] = field(default=())

    def matches(self, line: str) -> bool:
        low = line.lower()
        return any(n in low for n in self.needle) and bool(self.pattern.search(line))


def _rule(id, severity, title, pattern, needle, fix, doc=INSTALL_DOC, components=()):
    return LogRule(id, severity, title, re.compile(pattern, re.I), tuple(needle), fix, doc, tuple(components))


RULES = (
    _rule("LOG001", CRITICAL, "TMM could not bind its network driver (DPDK)",
          r"xnet DPDK Driver Configuration Error|Failed to bind \S+ driver", ["dpdk", "failed to bind"],
          "On the node, confirm the vfio_pci module is loaded (lsmod | grep vfio, then modprobe vfio_pci). "
          "Check that the SR-IOV device plugin is running and that the network attachment definitions "
          "used by TMM exist.", ISSUES_DOC),
    _rule("LOG002", CRITICAL, "TMM rejected a static route",
          r"ERR_RTE", ["err_rte"],
          "Ingress traffic will fail until the route resolves. Check that the node's "
          "k8s.ovn.org/node-primary-ifaddr annotation holds the IP of the interface on the internal "
          "network, in the same CIDR as the TMM internal self IP.", ISSUES_DOC),
    _rule("LOG003", CRITICAL, "An admission webhook certificate is expired or not trusted",
          r"webhook.*(?:x509|certificate has expired|not yet valid|unknown authority)"
          r"|(?:x509|certificate has expired).*webhook", ["webhook"],
          "New or changed F5 resources are rejected while this lasts. Check the ClusterIssuer, the "
          "cert-manager.io/inject-ca-from annotation on the validating webhook, and stale tls-* secrets.",
          ISSUES_DOC),
    _rule("LOG004", WARNING, "TLS certificate errors",
          r"^(?!.*webhook).*(?:x509: |certificate has expired)", ["x509: ", "certificate has expired"],
          "Compare the certificate dates with the node clocks, and check the cert-manager Certificates "
          "and the issuer that signed them.", ISSUES_DOC),
    _rule("LOG005", WARNING, "Inotify limits are too low",
          r"too many open files|failed to create (?:log|fsnotify) watcher",
          ["too many open files", "log watcher", "fsnotify watcher"],
          "On the nodes set fs.inotify.max_user_watches=1048576, fs.inotify.max_user_instances=8192 and "
          "fs.inotify.max_queued_events=65536 in /etc/sysctl.conf, then run sysctl -p.", ISSUES_DOC),
    _rule("LOG006", WARNING, "Multus could not replace its shim binary",
          r"multus-shim.*text file busy|text file busy.*multus-shim", ["text file busy"],
          "On the affected node delete /opt/cni/bin/multus-shim, then delete the failing multus pod so "
          "that it is recreated.", INSTALL_DOC),
    _rule("LOG010", CRITICAL, "The license has expired",
          r"License expired on", ["license expired on"],
          "Renew the subscription in MyF5, then update the License resource with the new key.",
          CWC_LOG_DOC),
    _rule("LOG011", CRITICAL, "License activation failed",
          r"Failed to activate JWT|Failed to create new license server",
          ["failed to activate jwt", "new license server"],
          "Check that the license key is complete and quoted in the License resource. In connected mode, "
          "check DNS, proxy and firewall access from the CWC pod to F5's licensing service.",
          CWC_LOG_DOC),
    _rule("LOG012", CRITICAL, "CWC is waiting for a License resource",
          r"cpcl-config-secret.*not found|waiting for License CR", ["cpcl-config-secret", "waiting for license"],
          "Apply the License resource in the CWC namespace. Until then TMM stays in standby and VLANs "
          "do not become Programmed.", LICENSE_DOC),
    _rule("LOG013", WARNING, "License telemetry reports are failing",
          r"failed to (?:send|collect|download|start) telemetry",
          ["send telemetry", "collect telemetry", "download telemetry", "start telemetry"],
          "In connected mode, check outbound access from the CWC pod. In disconnected mode, download the "
          "report and submit it by hand.", CWC_LOG_DOC, ["cwc"]),
    _rule("LOG014", WARNING, "A component lost its RabbitMQ connection",
          r"Failed to establish connection to rabbitmq|Connection to RabbitMQ lost", ["connection to rabbitmq"],
          "A few lines around a restart are normal. If they go on, check the f5-rabbit pod, its service, "
          "and its TLS secrets.", CWC_LOG_DOC),
    _rule("LOG020", WARNING, "The CNE controller cannot reach TMM over gRPC",
          r"grpc.*(?:unavailable|connection refused|deadline exceeded|transport:)"
          r"|(?:connection refused|deadline exceeded).*grpc", ["grpc"],
          "Configuration does not reach TMM while this lasts. Confirm TMM is running and that the gRPC "
          "TLS secrets exist and match.", INSTALL_DOC, ["controller"]),
    _rule("LOG021", CRITICAL, "A process was killed for running out of memory",
          r"Out of memory: Kill|oom-kill:|Memory cgroup out of memory", ["out of memory", "oom-kill:"],
          "Find the process named in the line, and raise its memory limit or free memory on the node.",
          INSTALL_DOC),
    _rule("LOG022", CRITICAL, "A process crashed",
          r"\bsegfault at\b|SIGSEGV|(?:^|[^\w])panic: |fatal error: ", ["segfault", "sigsegv", "panic: ", "fatal error: "],
          "Collect the core file and open a case with F5 Support, with the log lines around this one.",
          INSTALL_DOC),
    _rule("LOG023", CRITICAL, "No hugepages are configured on a node",
          r"^HugePages_Total:\s+0\s*$", ["hugepages_total"],
          "If TMM runs on this node, reserve 2 MiB hugepages and restart the kubelet.", INSTALL_DOC),
    _rule("LOG024", CRITICAL, "The controller could not open a port",
          r"bind: address already in use", ["bind: address already in use"],
          "Two containers in the pod want the same port. Change one of them in the Helm values.", INSTALL_DOC,
          ["controller"]),
    _rule("LOG025", CRITICAL, "The controller could not configure TMM",
          r"Could not configure TMM", ["could not configure tmm"],
          "TMM can be left with only part of its configuration. Check that TMM is healthy, then look at the reason in "
          "the line.", INSTALL_DOC, ["controller"]),
    _rule("LOG026", CRITICAL, "The license key could not be verified",
          r"JWT verification failed", ["jwt verification failed"],
          "Check that the key is complete. If the line also names an expired certificate, the key set that CWC uses to "
          "verify it is out of date.", LICENSE_DOC),
    _rule("LOG027", WARNING, "The metrics operator timed out",
          r"query timed out in expression evaluation", ["query timed out in expression evaluation"],
          "Metrics can be late or missing. Traffic is not affected.", INSTALL_DOC, ["observer"]),
)
RULES_BY_ID = {r.id: r for r in RULES}
# Most lines match nothing. Plain searches for these over whole blocks are many
# times faster than testing each line, so keep every needle specific.
NEEDLES = tuple(sorted({n.encode() for r in RULES for n in r.needle}))
