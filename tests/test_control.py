from egress_auth_proxy.config import Config
from egress_auth_proxy.control import build_app
from egress_auth_proxy.store import RuleStore


def _payload(value="Bearer t"):
    return {
        "proxy_config": {
            "rules": [
                {
                    "name": "github-api",
                    "match_hosts": ["api.github.com"],
                    "headers": [{"name": "Authorization", "type": "opaque", "value": value}],
                }
            ]
        }
    }


async def test_patch_requires_api_key(aiohttp_client):
    store = RuleStore()
    client = await aiohttp_client(build_app(store, Config(api_key="secret")))
    resp = await client.patch("/v2/sandboxes/boxes/b", json=_payload())
    assert resp.status == 401
    assert store.box_count() == 0


async def test_patch_applies_rules(aiohttp_client):
    store = RuleStore()
    client = await aiohttp_client(build_app(store, Config(api_key="secret")))
    resp = await client.patch(
        "/v2/sandboxes/boxes/b", json=_payload(), headers={"X-API-Key": "secret"}
    )
    assert resp.status == 200
    assert store.headers_for("api.github.com") == {"Authorization": "Bearer t"}


async def test_patch_rejects_bad_body(aiohttp_client):
    store = RuleStore()
    client = await aiohttp_client(build_app(store, Config(api_key="secret")))
    resp = await client.patch(
        "/v2/sandboxes/boxes/b", json={"nope": 1}, headers={"X-API-Key": "secret"}
    )
    assert resp.status == 400


async def test_allow_no_auth_mode(aiohttp_client):
    store = RuleStore()
    client = await aiohttp_client(build_app(store, Config(api_key=None, allow_no_auth=True)))
    resp = await client.patch("/v2/sandboxes/boxes/b", json=_payload())
    assert resp.status == 200


async def test_delete_box(aiohttp_client):
    store = RuleStore()
    store.set_box("b", [])
    client = await aiohttp_client(build_app(store, Config(api_key="secret")))
    resp = await client.delete("/v2/sandboxes/boxes/b", headers={"X-API-Key": "secret"})
    assert resp.status == 200
    assert store.box_count() == 0


async def test_healthz_is_unauthenticated(aiohttp_client):
    client = await aiohttp_client(build_app(RuleStore(), Config(api_key="secret")))
    resp = await client.get("/healthz")
    assert resp.status == 200
