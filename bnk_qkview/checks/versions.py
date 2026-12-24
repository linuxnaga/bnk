"""Versions that do not fit together, or do not fit what F5 supports."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterator, List, Set, Tuple

from .. import releases
from ..logrules import DOCS
from ..model import CRITICAL, INFO, WARNING, Bundle, Finding, clean, dicts, dig
from . import NotEnoughData, check
from .workloads import pods

MANIFEST_DOC = DOCS + ("install/bnk-host-self-managed-flo/prepare-to-install/"
                       "download-the-release-manifest-and-create-its-companion-script.html")


def _images(bundle: Bundle) -> Iterator[Tuple[str, str, str, str, str]]:
    """(namespace, image name, tag, pod, source) for every BNK container."""
    for p in pods(bundle):
        for key in ("initContainers", "containers"):
            for c in dicts(p.spec.get(key)):
                name, tag = releases.split_image(str(c.get("image") or ""))
                if name and tag:
                    yield p.namespace, name, tag, p.name, p.source


@check("VER001", "Each component runs one image version", "Pod")
def mixed_images(bundle: Bundle) -> Iterator[Finding]:
    images: Dict[Tuple[str, str], Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
    for namespace, name, tag, pod, _ in _images(bundle):
        images[(namespace, name)][tag].add(pod)
    for (namespace, name), tags in sorted(images.items()):
        if len(tags) > 1:
            yield Finding("VER001", WARNING, "Pods run different versions of one image", f"{name} in namespace {namespace}",
                          [clean(f"{tag}: {', '.join(sorted(who)[:5])}{' and more' if len(who) > 5 else ''}")
                           for tag, who in sorted(tags.items())],
                          "An upgrade is still running or has stalled. Check the lifecycle operator and the rollout.",
                          topic="mixed-images")


@check("VER002", "CNE instances use one BNK release", "CNEInstance")
def mixed_releases(bundle: Bundle) -> Iterator[Finding]:
    found = releases.instances(bundle)
    if not found:
        raise NotEnoughData("no CNEInstance names a release manifest version")
    if len({r for _, r in found}) > 1:
        yield Finding("VER002", WARNING, "CNE instances use different BNK releases", f"{len(found)} instances",
                      [clean(f"{c.ref}: {c.spec.get('manifestVersion')}") for c, _ in found],
                      "They share the CNE core and the CRDs. Bring them to one release, unless an upgrade is in progress.",
                      [c.source for c, _ in found], topic="mixed-releases")


@check("VER003", "F5 supports this Kubernetes version", "Node")
def platform(bundle: Bundle) -> Iterator[Finding]:
    release = releases.detect(bundle)
    if release is None:
        raise NotEnoughData("the BNK release is not known, give it with --release")
    listed = releases.SUPPORTED.get(release)
    if listed is None:
        raise NotEnoughData(f"no list of supported platforms is on file for BNK {releases.show(release)}")
    dpu = [dig(c.raw, "spec", "dpu", "enabled") for c in bundle.of("CNEInstance")]
    groups: Dict[Tuple[bool, str], List[str]] = defaultdict(list)
    for n in bundle.of("Node"):
        version = releases.kubernetes(n)
        if version and not any("robin.io" in str(k) for k in n.labels):  # Robin has a version list of its own
            groups[(releases.is_openshift(n), version)].append(n.name)
    for (openshift, version), nodes in sorted(groups.items()):
        if openshift:
            running = releases.OPENSHIFT_KUBERNETES.get(version)
            allowed, label = listed.openshift, "OpenShift"
            if running is None:
                continue
        else:
            running, label = version, "Kubernetes"
            allowed = listed.host if dpu and all(d is False for d in dpu) else listed.dpu | listed.host
        if running not in allowed:
            yield Finding("VER003", WARNING, f"{label} {running} is not on F5's list for this release",
                          f"{len(nodes)} node{'s' if len(nodes) != 1 else ''}",
                          [f"BNK {releases.show(release)} lists {label} {', '.join(sorted(allowed))}",
                           "nodes: " + clean(", ".join(sorted(nodes)[:5]))],
                          "F5 Support may ask you to move to a listed version. Check the release notes, because this "
                          f"list was copied on {releases.AS_OF}.", [], releases.notes(release), topic="platform")


@check("VER004", "Nodes run one Kubernetes version", "Node")
def skew(bundle: Bundle) -> Iterator[Finding]:
    versions: Dict[str, List[str]] = defaultdict(list)
    for n in bundle.of("Node"):
        if releases.kubernetes(n):
            versions[releases.kubernetes(n)].append(n.name)
    if len(versions) > 1:
        yield Finding("VER004", INFO, "Nodes run different Kubernetes versions", f"{len(bundle.of('Node'))} nodes",
                      [clean(f"{v}: {', '.join(sorted(names)[:5])}") for v, names in sorted(versions.items())],
                      "Normal during an upgrade. Otherwise bring the nodes to one version.", topic="skew")


@check("VER005", "The BNK release has the newest fixes")
def newest(bundle: Bundle) -> Iterator[Finding]:
    release = releases.detect(bundle)
    if release is None:
        raise NotEnoughData("the BNK release is not known, give it with --release")
    if release[:2] not in releases.NEWEST:
        raise NotEnoughData(f"no list of patches is on file for BNK {release[0]}.{release[1]}")
    latest, fixes = releases.NEWEST[release[:2]]
    if release < latest:
        yield Finding("VER005", WARNING, f"BNK {releases.show(latest)} has security fixes that this release lacks",
                      f"BNK {releases.show(release)}", [f"fixed in {releases.show(latest)}: {fixes}"],
                      "Read the release notes, and plan the upgrade.", [], releases.notes(latest), topic="patch")


@check("VER006", "Images match the F5 release manifest", "Pod")
def manifest(bundle: Bundle) -> Iterator[Finding]:
    if bundle.manifest is None:
        raise NotEnoughData("no release manifest given, use --manifest")
    entries = dicts(bundle.manifest.get("releases"))
    release = releases.detect(bundle)
    if release:
        entries = [e for e in entries if releases.parse(e.get("version")) == release]
    if len(entries) != 1:
        raise NotEnoughData("the manifest does not hold exactly one entry for the BNK release in this bundle")
    wanted: Dict[str, Set[str]] = defaultdict(set)
    for image in dicts(entries[0].get("docker_images")):
        wanted[str(image.get("name")).rpartition("/")[2]].add(str(image.get("version")))
    wrong: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)
    for namespace, name, tag, pod, _ in _images(bundle):
        if name in wanted and tag not in wanted[name]:
            wrong[(namespace, name, tag)].append(pod)
    for (namespace, name, tag), who in sorted(wrong.items()):
        yield Finding("VER006", CRITICAL, "Image is not the version in the release manifest",
                      f"{name} in namespace {namespace}",
                      [clean(f"running {tag}, manifest has {', '.join(sorted(wanted[name]))}"),
                       "pods: " + clean(", ".join(sorted(who)[:5]))],
                      "Mixed releases are not tested by F5. Finish the upgrade, or look for an image override in the "
                      "Helm values or the CNEInstance.", [], MANIFEST_DOC, topic="wrong-image")
