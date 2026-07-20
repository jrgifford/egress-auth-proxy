"""Runtime configuration, resolved from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    # Data plane: the MITM forward proxy. Loopback-only by default so only
    # same-pod (shared netns) containers can route through it.
    data_host: str = "127.0.0.1"
    data_port: int = 8080
    # Control plane: the LangSmith-compatible config API. Bound to all
    # interfaces by default so a separate orchestrator pod can configure it;
    # protected by an API key that never enters the client sandbox.
    control_host: str = "0.0.0.0"
    control_port: int = 8081
    api_key: str | None = None
    allow_no_auth: bool = False
    # mitmproxy confdir holding the (per-pod, ephemeral) CA. The client trusts
    # the public cert written here; the private key stays in this container.
    confdir: str = "/certs"
    # "single" (sidecar): merge all configured boxes. "multi" (future central
    # gateway): resolve the box by connection source before matching.
    tenancy: str = "single"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Config:
        e = os.environ if env is None else env
        api_key = e.get("EAP_CONTROL_API_KEY") or None
        allow_no_auth = _bool(e.get("EAP_ALLOW_NO_AUTH", "false"))
        if not api_key and not allow_no_auth:
            raise ValueError(
                "EAP_CONTROL_API_KEY is required (or set EAP_ALLOW_NO_AUTH=true for local/dev)"
            )
        return cls(
            data_host=e.get("EAP_DATA_HOST", "127.0.0.1"),
            data_port=int(e.get("EAP_DATA_PORT", "8080")),
            control_host=e.get("EAP_CONTROL_HOST", "0.0.0.0"),
            control_port=int(e.get("EAP_CONTROL_PORT", "8081")),
            api_key=api_key,
            allow_no_auth=allow_no_auth,
            confdir=e.get("EAP_CONFDIR", "/certs"),
            tenancy=e.get("EAP_TENANCY", "single"),
        )
