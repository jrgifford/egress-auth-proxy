from egress_auth_proxy.addon import InjectAddon
from egress_auth_proxy.config import Config
from egress_auth_proxy.rules import parse_rules
from egress_auth_proxy.store import RuleStore


class _Request:
    def __init__(self, host):
        self.pretty_host = host
        self.headers = {}


class _Flow:
    def __init__(self, host):
        self.request = _Request(host)


def _addon():
    store = RuleStore()
    store.set_box(
        "b",
        parse_rules(
            [
                {
                    "name": "github",
                    "match_hosts": ["github.com", "*.github.com"],
                    "headers": [{"name": "Authorization", "value": "Basic xyz"}],
                }
            ]
        ),
    )
    return InjectAddon(store, Config(api_key="k"))


def test_injects_on_matching_host():
    flow = _Flow("api.github.com")
    _addon().request(flow)
    assert flow.request.headers["Authorization"] == "Basic xyz"


def test_no_injection_off_host():
    flow = _Flow("example.com")
    _addon().request(flow)
    assert "Authorization" not in flow.request.headers


def test_missing_host_is_noop():
    flow = _Flow("")
    _addon().request(flow)
    assert flow.request.headers == {}
