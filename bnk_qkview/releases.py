"""What F5 has published about BNK releases.

Copied by hand from the release notes on clouddocs.f5.com on 2026-12-24. Update
this file when F5 ships a release. Anything not listed here is treated as
unknown, and never as unsupported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Tuple

from .model import Bundle, Resource, dig

AS_OF = "2026-12-24"
Release = Tuple[int, int, int]

_LATEST = "https://clouddocs.f5.com/bigip-next-for-kubernetes/latest/releases/release-notes-bnk-{}.html"
_DOCS = {
    (2, 2, 4): "https://clouddocs.f5.com/bigip-next-for-kubernetes/2.2/releases/release-notes-bnk-dpu-2.2.4.html",
    (2, 3, 4): "https://clouddocs.f5.com/bigip-next-for-kubernetes/2.3/releases/release-notes-bnk-2.3.4.html",
}


def notes(release: Release) -> str:
    return _DOCS.get(release) or _LATEST.format(show(release))


def show(release: Release) -> str:
    return ".".join(map(str, release))


@dataclass(frozen=True)
class Platforms:
    dpu: FrozenSet[str]  # Kubernetes minor versions for DPU installs
    host: FrozenSet[str]  # the same for host installs
    openshift: FrozenSet[str]


def _platforms(openshift: str) -> Platforms:
    return Platforms(frozenset({"1.30", "1.35"}), frozenset({"1.35"}), frozenset(openshift.split()))


SUPPORTED: Dict[Release, Platforms] = {
    (2, 2, 4): _platforms("4.16 4.18"),
    (2, 3, 4): _platforms("4.16 4.18 4.22"),
    (2, 4, 0): _platforms("4.16 4.18 4.22"),
    (2, 4, 1): _platforms("4.16 4.18 4.20 4.22"),
    (2, 4, 3): _platforms("4.16 4.18 4.20 4.22"),
}

# Newest patch of each line, and the security fixes in it.
NEWEST: Dict[Tuple[int, int], Tuple[Release, str]] = {
    (2, 3): ((2, 3, 4), "CVE-2026-94127"),
    (2, 4): ((2, 4, 3), "CVE-2026-125272, CVE-2026-123637, CVE-2026-121812, CVE-2026-126822, CVE-2026-120722, "
                        "CVE-2026-120285, CVE-2026-120292, CVE-2026-116953 and CVE-2026-121805"),
}

# Each OpenShift minor version ships one Kubernetes minor version.
OPENSHIFT_KUBERNETES = {"1.29": "4.16", "1.30": "4.17", "1.31": "4.18", "1.32": "4.19", "1.33": "4.20",
                        "1.34": "4.21", "1.35": "4.22"}


def parse(text: object) -> Optional[Release]:
    """Read "2.4.3", or a manifest version such as "2.3.1-3.2598.3-0.0.304"."""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)(?![\d.])", str(text or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def instances(bundle: Bundle) -> List[Tuple[Resource, Release]]:
    found = [(c, parse(c.spec.get("manifestVersion"))) for c in bundle.of("CNEInstance")]
    return [(c, r) for c, r in found if r]


def detect(bundle: Bundle) -> Optional[Release]:
    """The release given with --release, or the only one that the CNEInstances name."""
    if bundle.release:
        return bundle.release
    found = {r for _, r in instances(bundle)}
    return found.pop() if len(found) == 1 else None


def kubernetes(node: Resource) -> str:
    m = re.match(r"v?(\d+\.\d+)", str(dig(node.raw, "status", "nodeInfo", "kubeletVersion", default="")))
    return m.group(1) if m else ""


def is_openshift(node: Resource) -> bool:
    return any("openshift.io/" in str(k) for k in node.labels) or "CoreOS" in str(
        dig(node.raw, "status", "nodeInfo", "osImage", default=""))


def split_image(image: str) -> Tuple[str, str]:
    """("tmm-img", "v10.1") from "repo.f5.com/images/tmm-img:v10.1". No version when only a digest is given."""
    name = image.partition("@")[0].rpartition("/")[2]
    base, _, tag = name.partition(":")
    return base, tag
