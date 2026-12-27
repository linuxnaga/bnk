"""Replace names and addresses in a report by neutral labels such as node-1.

The same value always gets the same label, so the report still makes sense, and
the key file lets its owner translate it back. BNK's own names are kept, since
F5 Support needs them.

This works on patterns and on the object names in the bundle. A customer name
which appears only inside a log line can get through.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Dict, Iterator, List, Tuple

from .loader import _PLURALS
from .model import Bundle, CheckResult, Finding, Moment, dicts

_SYSTEM_NAMESPACES = {"default", "kube-system", "kube-public", "kube-node-lease", "cert-manager", "openshift", ""}
# Kinds whose names come from F5, Kubernetes or a vendor, and not from the customer.
_KEEP_KINDS = {"CustomResourceDefinition", "Event"}
# Too common as plain words. Replacing them would damage the text and protect nothing.
_KEEP_WORDS = {"internal", "external", "default", "http", "https", "tcp", "udp", "true", "false", "main", "tmm", "bnk",
               "gateway", "node", "pod", "service", "license", "test", "server", "client", "certificate", "nfs", "all"}
_PUBLIC = ("f5.com", "f5net.com", "k8s.io", "kubernetes.io", "cert-manager.io", "nvidia.com", "openshift.io", "ovn.org",
           "docker.io", "github.com", "cncf.io")
_FILES = {"log", "json", "yaml", "yml", "txt", "gz", "tar", "tgz", "conf", "out", "go", "py", "c", "cc", "cpp", "h", "lua",
          "sock", "so", "service", "crt", "key", "pem", "csv", "xml", "html", "md", "cfg", "ini", "sh", "zst", "bz2", "xz"}

# Names that F5 or the platform gives. Only the start counts: "acme-tmm" is a customer's name.
_OURS = re.compile(r"f5|spk-|tls-f5|cwc-|crd-installer|otel-collector|observer|external-(?:otelsvr|f5ing)|far-pull-secret|"
                   r"cluster-wide-controller|kube-|cert-manager|multus|sriov")

_REFERENCES = {"egressSnatpool": "snatpool", "gatewayClassName": "gatewayclass", "storageClassName": "storageclass",
               "secretName": "secret", "claimName": "persistentvolumeclaim", "nodeName": "node", "ruleList": "f5bigfwrulelist",
               "vrf": "vrf", "vlan": "f5spkvlan", "vxlanRef": "vxlan", "publisher": "f5bigloghslpub",
               "firewallEnforcedPolicy": "f5bigfwpolicy", "logProfile": "f5biglogprofile", "sectionName": "section"}
_REFERENCE_LISTS = {"addressLists": "f5bigcneaddresslist", "portLists": "f5bigcneportlist", "interconnectVrf": "vrf",
                    "vlanList": "f5spkvlan", "networkAttachments": "networkattachmentdefinition", "namespaces": "namespace",
                    "watchNamespaces": "namespace"}
_REFERENCE_BLOCKS = {"parentRefs": "gateway", "parentRef": "gateway", "backendRefs": "service", "issuerRef": "issuer",
                     "involvedObject": "object", "regarding": "object", "certificateRefs": "secret",
                     "templateRef": "routingtemplate", "extensionRefs": "policy", "targetRefs": "gateway", "vrfRef": "vrf",
                     "networkRef": "network", "networkRefs": "network", "ipamRefs": "ipam", "vtepIpamRefs": "ipam",
                     "networkAttachmentRef": "attachment", "sourceNATPoolRef": "snatpool", "parametersRef": "gatewaysettings",
                     "secretRef": "secret", "jwksConfigMapRef": "configmap", "networks": "network", "ipams": "ipam",
                     "vrfs": "vrf", "staticRoutes": "route", "egressConfigs": "section", "sourceNATPools": "snatpool",
                     "networkAttachments": "attachment", "networkAttachmentDefinitions": "networkattachmentdefinition",
                     "rule": "rule", "listeners": "listener"}

_KEEP_PATHS = {"cluster", "logs", "log", "var", "etc", "proc", "sys", "tmp", "opt", "usr", "api", "resources", "resource",
               "commands", "command", "cmd", "out", "output", "current", "previous", "containers", "container", "files",
               "kube", "kubernetes", "kube_resources", "namespaces", "qkview", "meminfo", "dmesg", "messages", "syslog",
               "core", "status", "manifest", "events", "tmm", "default", *_PLURALS}

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_UUID = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)
_MAC = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
_IP6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\d{1,3}(?:\.\d{1,3}){3})?(?![\w:])")
_IP4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)")
_IP_HOST = re.compile(r"\bip-\d{1,3}(?:-\d{1,3}){3}\b")
_DOMAIN = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9_](?:[\w-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z-]*[A-Za-z](?![\w-])")


def _references(value: Any, depth: int = 0) -> Iterator[Tuple[str, str]]:
    """(label, name) for every other object that this one names."""
    if depth > 10:
        return
    if isinstance(value, list):
        for item in value:
            yield from _references(item, depth + 1)
    elif isinstance(value, dict):
        for key, inner in value.items():
            if key in _REFERENCES and isinstance(inner, str):
                yield _REFERENCES[key], inner
                continue
            if key in _REFERENCE_LISTS and isinstance(inner, list):
                for name in inner:
                    if isinstance(name, str) and not (_REFERENCE_LISTS[key] == "namespace" and _system(name)):
                        yield _REFERENCE_LISTS[key], name
            if key in _REFERENCE_BLOCKS:
                for ref in dicts(inner if isinstance(inner, list) else [inner]):
                    if isinstance(ref.get("name"), str):
                        yield _REFERENCE_BLOCKS[key], ref["name"]
                    if isinstance(ref.get("namespace"), str) and not _system(ref["namespace"]):
                        yield "namespace", ref["namespace"]
            if isinstance(inner, (dict, list)):
                yield from _references(inner, depth + 1)


def _system(namespace: str) -> bool:
    return namespace in _SYSTEM_NAMESPACES or namespace.startswith(("f5-", "kube-", "openshift-"))


class Redactor:
    def __init__(self, bundle: Bundle) -> None:
        self.key: Dict[str, str] = {}  # label -> real value
        self._labels: Dict[str, str] = {}
        self._counts: Dict[str, int] = {}
        names: List[str] = []
        for r in bundle.resources:
            if r.kind == "Node":
                self._name(names, "node", r.name)
                for address in dicts(r.status.get("addresses")):
                    if address.get("type") in ("Hostname", "InternalDNS", "ExternalDNS"):
                        self._name(names, "node", str(address.get("address")))
        for r in bundle.resources:
            space = r.name if r.kind == "Namespace" else r.namespace
            if not _system(space):
                self._name(names, "namespace", space)
        for r in bundle.resources:
            if r.kind not in _KEEP_KINDS | {"Node", "Namespace"} and not _OURS.match(r.name):
                self._name(names, r.kind.lower(), r.name)
            pool = r.spec.get("name")  # F5 resources can carry a second name
            if r.kind.startswith("F5") and isinstance(pool, str):
                self._name(names, r.kind.lower(), pool)
        # Names that are only referred to matter most when the object is missing.
        for r in bundle.resources:
            for what, value in _references(r.raw):
                if not _OURS.match(value):
                    self._name(names, what, value)
        # Longest first, so that shop-eu is not read as shop.
        options = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
        self._names = re.compile(rf"(?<![A-Za-z0-9-])(?:{options})(?![A-Za-z0-9-])") if options else None

    def _name(self, names: List[str], what: str, value: str) -> None:
        if len(value) > 1 and value.lower() not in _KEEP_WORDS and not value.isdigit() and value not in self._labels:
            names.append(value)
            self._label(what, value)

    def _label(self, what: str, value: str) -> str:
        if value not in self._labels:
            self._counts[what] = self._counts.get(what, 0) + 1
            self._labels[value] = f"{what}-{self._counts[what]}"
            self.key[self._labels[value]] = value
        return self._labels[value]

    def text(self, text: str) -> str:
        def label(what: str) -> Callable[[re.Match], str]:
            return lambda m: self._label(what, m.group())

        def address(m: re.Match) -> str:
            try:
                ip = ipaddress.ip_address(m.group())
            except ValueError:
                return m.group()  # a time, or a version
            return m.group() if ip.is_loopback or ip.is_unspecified else self._label("ip", str(ip))

        def domain(m: re.Match) -> str:
            name = m.group().lower()
            if name.rpartition(".")[2] in _FILES or any(name == p or name.endswith("." + p) for p in _PUBLIC):
                return m.group()
            return self._label("host", m.group())

        out = _EMAIL.sub(label("email"), str(text))
        out = _UUID.sub(label("id"), out)
        if self._names:
            out = self._names.sub(lambda m: self._labels[m.group()], out)
        out = _DOMAIN.sub(domain, out)
        out = _IP_HOST.sub(label("host"), out)
        out = _MAC.sub(label("mac"), out)
        out = _IP4.sub(address, out)
        return _IP6.sub(address, out)


    def path(self, path: str) -> str:
        """Folders are often named after pods and namespaces, so only names known to be harmless stay."""
        def part(m: re.Match) -> str:
            stem, dot, rest = m.group().partition(".")
            if not stem or _OURS.match(stem) or stem.lower() in _KEEP_PATHS:
                return self.text(m.group())
            ending = "." + rest if dot and all(x.lower() in _FILES for x in rest.split(".")) else ""
            return self._labels.get(stem) or self._label("path", stem + ending) + ending
        return re.sub(r"[^/!]+", part, path)

    def line(self, text: str, sources: List[str]) -> str:
        """Evidence from a log starts with the path of the file."""
        for source in sources:
            if text.startswith((source + ":", source + " ")):
                return self.path(source) + self.text(text[len(source):])
        return self.text(text)


# These build their advice from bundle data. All other advice is fixed text.
_ADVICE_WITH_DATA = {"EGR001", "LIC002"}


def apply(bundle: Bundle, findings: List[Finding], results: List[CheckResult], moments: List[Moment]) -> Redactor:
    """Redact everything a report prints. Call it last, because the bundle's own paths change too."""
    r = Redactor(bundle)
    for f in findings:
        f.title, f.subject = r.text(f.title), r.text(f.subject)
        f.evidence, f.sources = [r.line(e, f.sources) for e in f.evidence], [r.path(s) for s in f.sources]
        if f.check in _ADVICE_WITH_DATA:
            f.fix = r.text(f.fix)
    for m in moments:
        m.subject, m.text, m.source = r.text(m.subject), r.text(m.text), r.path(m.source)
    for c in results:
        c.reason = r.text(c.reason)
    for record in bundle.files:
        record.path, record.detail = r.path(record.path), r.text(record.detail)
    bundle.root = "(hidden)"
    return r
