"""mitmproxy addon: inject configured headers into matching requests.

Kept free of mitmproxy/aiohttp imports at module load (the control server is
imported lazily) so the injection logic is unit-testable with a duck-typed
flow and no proxy runtime installed.
"""

from __future__ import annotations

import asyncio
import logging

from .config import Config
from .store import RuleStore

logger = logging.getLogger("egress_auth_proxy.addon")


class InjectAddon:
    def __init__(self, store: RuleStore, config: Config) -> None:
        self._store = store
        self._config = config
        self._runner = None

    # -- mitmproxy lifecycle -------------------------------------------------

    def running(self) -> None:
        # Start the control API on mitmproxy's own event loop.
        asyncio.get_event_loop().create_task(self._start_control())

    async def _start_control(self) -> None:
        from .control import start_control_server

        try:
            self._runner = await start_control_server(self._store, self._config)
        except Exception:
            logger.exception("failed to start control API")

    async def done(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()

    # -- request interception ------------------------------------------------

    def request(self, flow) -> None:  # noqa: ANN001 - mitmproxy HTTPFlow, duck-typed
        host = getattr(flow.request, "pretty_host", "") or ""
        if not host:
            return
        for name, value in self._store.headers_for(host).items():
            flow.request.headers[name] = value
