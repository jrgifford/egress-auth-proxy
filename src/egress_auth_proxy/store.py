"""In-memory store of per-box rulesets."""

from __future__ import annotations

import threading

from .rules import Rule, headers_for_host


class RuleStore:
    """Thread-safe store mapping a box (sandbox) name to its ruleset.

    Single-tenant (sidecar) mode resolves every request against the union of
    all configured boxes -- there is normally exactly one, so the box name is
    effectively a label. Multi-tenant mode (future central gateway) will first
    resolve the owning box from the connection source, then match only its
    ruleset; ``source`` is threaded through now so that change stays local.
    """

    def __init__(self, tenancy: str = "single") -> None:
        self._tenancy = tenancy
        self._boxes: dict[str, list[Rule]] = {}
        self._lock = threading.Lock()

    def set_box(self, name: str, rules: list[Rule]) -> None:
        with self._lock:
            self._boxes[name] = list(rules)

    def remove_box(self, name: str) -> None:
        with self._lock:
            self._boxes.pop(name, None)

    def box_count(self) -> int:
        with self._lock:
            return len(self._boxes)

    def headers_for(self, host: str, source: str | None = None) -> dict[str, str]:
        with self._lock:
            rulesets = list(self._boxes.values())
        merged: dict[str, str] = {}
        for rules in rulesets:
            merged.update(headers_for_host(rules, host))
        return merged
