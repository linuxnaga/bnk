"""The check registry.

A check is a function which takes a Bundle and yields Findings. `needs` lists
the resource kinds it reads: when the bundle holds none of them the check is
reported as skipped, so missing data never looks like a healthy cluster.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Tuple

from ..model import Bundle, CheckResult, Finding


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    needs: Tuple[str, ...]
    run: Callable[[Bundle], Iterable[Finding]]


CHECKS: List[Check] = []


def check(id: str, title: str, *needs: str):
    def register(fn: Callable[[Bundle], Iterable[Finding]]):
        CHECKS.append(Check(id, title, needs, fn))
        return fn

    return register


def run_all(bundle: Bundle) -> Tuple[List[Finding], List[CheckResult]]:
    findings: List[Finding] = []
    results: List[CheckResult] = []
    kinds = {r.kind for r in bundle.resources}
    for c in CHECKS:
        if c.needs and not kinds.intersection(c.needs):
            results.append(CheckResult(c.id, c.title, "skipped", "no " + " or ".join(c.needs) + " data in the bundle"))
            continue
        try:
            found = list(c.run(bundle))
        except NotEnoughData as exc:
            results.append(CheckResult(c.id, c.title, "skipped", str(exc)))
            continue
        except Exception as exc:  # odd data must not hide the other checks' results
            results.append(CheckResult(c.id, c.title, "error", f"{type(exc).__name__}: {exc}"))
            continue
        findings.extend(found)
        results.append(CheckResult(c.id, c.title, "found" if found else "ok"))
    return findings, results


class NotEnoughData(Exception):
    """Raised by a check which finds that the bundle cannot answer its question."""


from . import config, deployment, logs, network, platform, security, versions, workloads  # noqa: E402,F401  (registers the checks)
