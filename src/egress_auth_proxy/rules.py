"""Rule model and host matching.

Mirrors the LangSmith sandbox proxy-config schema so existing clients that
``PATCH {"proxy_config": {"rules": [...]}}`` work unchanged. A rule matches one
or more hosts and injects a set of headers on any request to a matching host.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Header:
    """A header to inject. ``type`` follows the LangSmith schema; ``opaque``
    (the only type LangSmith emits) means the value is used verbatim."""

    name: str
    value: str
    type: str = "opaque"


@dataclass(frozen=True)
class Rule:
    name: str
    match_hosts: tuple[str, ...]
    headers: tuple[Header, ...]

    def matches_host(self, host: str) -> bool:
        return any(host_matches(pattern, host) for pattern in self.match_hosts)


def host_matches(pattern: str, host: str) -> bool:
    """Case-insensitive host match. Supports exact (``github.com``) and
    left-wildcard (``*.github.com``, matching any single-or-multi label
    subdomain but not the bare apex) patterns. Trailing dots are ignored."""
    pattern = pattern.strip().lower().rstrip(".")
    host = host.strip().lower().rstrip(".")
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        # "*.github.com" -> suffix ".github.com": matches api.github.com, not github.com.
        return host.endswith(pattern[1:])
    return host == pattern


def parse_rules(raw: object) -> list[Rule]:
    """Parse and validate the ``rules`` array from a proxy-config payload.

    Raises ValueError on any malformed rule so the control API can return 400
    rather than silently applying a partial/empty ruleset.
    """
    if not isinstance(raw, list):
        raise ValueError("rules must be a list")
    rules: list[Rule] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"rule[{i}] must be an object")
        hosts = item.get("match_hosts") or []
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise ValueError(f"rule[{i}].match_hosts must be a list of strings")
        if not hosts:
            raise ValueError(f"rule[{i}].match_hosts must not be empty")
        headers_raw = item.get("headers") or []
        if not isinstance(headers_raw, list):
            raise ValueError(f"rule[{i}].headers must be a list")
        headers: list[Header] = []
        for j, h in enumerate(headers_raw):
            if not isinstance(h, dict) or "name" not in h or "value" not in h:
                raise ValueError(f"rule[{i}].headers[{j}] requires 'name' and 'value'")
            headers.append(
                Header(
                    name=str(h["name"]),
                    value=str(h["value"]),
                    type=str(h.get("type", "opaque")),
                )
            )
        rules.append(
            Rule(name=str(item.get("name", "")), match_hosts=tuple(hosts), headers=tuple(headers))
        )
    return rules


def headers_for_host(rules: list[Rule], host: str) -> dict[str, str]:
    """Collect the headers every matching rule wants set on ``host``.

    Rules are applied in order; a later rule setting the same header name wins.
    """
    out: dict[str, str] = {}
    for rule in rules:
        if rule.matches_host(host):
            for header in rule.headers:
                out[header.name] = header.value
    return out
