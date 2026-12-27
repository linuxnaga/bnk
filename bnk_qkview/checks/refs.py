"""Look up objects that other objects name."""

from __future__ import annotations

from typing import List, Optional, Tuple

from ..model import CRITICAL, WARNING, Bundle, Finding, Resource, clean


class Refs:
    """Collects the broken references and settings of one resource, then makes one finding for each severity."""

    def __init__(self, bundle: Bundle, check: str, owner: Resource, doc: str) -> None:
        self.bundle, self.check, self.owner, self.doc = bundle, check, owner, doc
        self.missing: List[str] = []
        self.unsure: List[str] = []
        self.wrong: List[Tuple[str, str]] = []

    def need(self, kind: str, name: object, where: str, namespace: Optional[str] = None, only_if_sure: bool = False) -> Optional[Resource]:
        """Require that an object exists. `only_if_sure` is for kinds that qkviews often leave out."""
        if not name:
            return None
        space = self.owner.namespace if namespace is None else namespace
        found = self.bundle.find(kind, space, str(name))
        if found:
            return found
        text = clean(f"{where} names {kind} {space + '/' if space else ''}{name}")
        if self.bundle.collected(kind, space):
            self.missing.append(text)
        elif not only_if_sure:
            self.unsure.append(text)
        return None

    def bad(self, text: str, fix: str) -> None:
        self.wrong.append((clean(text), fix))

    def findings(self) -> List[Finding]:
        o, out = self.owner, []
        common = {"topic": "reference", "resource": o}
        if self.missing:
            out.append(Finding(self.check, CRITICAL, f"{o.kind} refers to something that does not exist", o.ref,
                               self.missing, "Create what is missing, or correct the name. Both must be in the namespace shown.",
                               [o.source], self.doc, **common))
        if self.unsure:
            out.append(Finding(self.check, WARNING, f"{o.kind} refers to something that is not in the qkview", o.ref,
                               self.unsure, "The qkview holds no object of this kind in that namespace, so it may only not "
                               "have been collected. Check that it exists.", [o.source], self.doc, **common))
        if self.wrong:
            out.append(Finding(self.check, CRITICAL, f"{o.kind} has settings that F5 does not allow", o.ref,
                               [t for t, _ in self.wrong], " ".join(dict.fromkeys(f for _, f in self.wrong)), [o.source],
                               self.doc, **common))
        return out
