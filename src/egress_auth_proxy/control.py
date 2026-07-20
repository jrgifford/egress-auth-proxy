"""LangSmith-compatible control API.

Serves ``PATCH /v2/sandboxes/boxes/{name}`` with a body of
``{"proxy_config": {"rules": [...]}}`` -- the exact contract LangSmith's
sandbox proxy-config API exposes and that existing clients already speak.

The API is deliberately write-only: there is no endpoint that echoes a rule's
header values back, so a client that can reach this port still cannot read the
injected credential.
"""

from __future__ import annotations

import hmac
import logging

from aiohttp import web

from .config import Config
from .rules import parse_rules
from .store import RuleStore

logger = logging.getLogger("egress_auth_proxy.control")


def _authorized(request: web.Request, config: Config) -> bool:
    if config.allow_no_auth:
        return True
    expected = config.api_key or ""
    provided = request.headers.get("X-API-Key", "")
    return bool(expected) and hmac.compare_digest(provided, expected)


async def _patch_box(request: web.Request) -> web.Response:
    config: Config = request.app["config"]
    store: RuleStore = request.app["store"]
    if not _authorized(request, config):
        return web.json_response({"error": "unauthorized"}, status=401)
    name = request.match_info["name"]
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid JSON body"}, status=400)
    proxy_config = (body or {}).get("proxy_config")
    if not isinstance(proxy_config, dict) or "rules" not in proxy_config:
        return web.json_response({"error": "missing proxy_config.rules"}, status=400)
    try:
        rules = parse_rules(proxy_config["rules"])
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    store.set_box(name, rules)
    logger.info("configured box %s with %d rule(s)", name, len(rules))
    return web.json_response({"id": name, "rules": len(rules)})


async def _delete_box(request: web.Request) -> web.Response:
    config: Config = request.app["config"]
    store: RuleStore = request.app["store"]
    if not _authorized(request, config):
        return web.json_response({"error": "unauthorized"}, status=401)
    name = request.match_info["name"]
    store.remove_box(name)
    return web.json_response({"id": name, "deleted": True})


async def _healthz(request: web.Request) -> web.Response:
    store: RuleStore = request.app["store"]
    return web.json_response({"status": "ok", "boxes": store.box_count()})


def build_app(store: RuleStore, config: Config) -> web.Application:
    app = web.Application()
    app["store"] = store
    app["config"] = config
    app.router.add_patch("/v2/sandboxes/boxes/{name}", _patch_box)
    app.router.add_delete("/v2/sandboxes/boxes/{name}", _delete_box)
    app.router.add_get("/healthz", _healthz)
    return app


async def start_control_server(store: RuleStore, config: Config) -> web.AppRunner:
    """Start the control API on the running event loop; return its runner."""
    app = build_app(store, config)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, config.control_host, config.control_port)
    await site.start()
    logger.info("control API listening on %s:%s", config.control_host, config.control_port)
    return runner
