from egress_auth_proxy.rules import parse_rules
from egress_auth_proxy.store import RuleStore


def _rules(host, value):
    return parse_rules(
        [
            {
                "name": "r",
                "match_hosts": [host],
                "headers": [{"name": "Authorization", "value": value}],
            }
        ]
    )


def test_single_tenant_resolves_configured_box():
    store = RuleStore()
    store.set_box("box1", _rules("github.com", "Basic a"))
    assert store.headers_for("github.com") == {"Authorization": "Basic a"}
    assert store.headers_for("example.com") == {}


def test_remove_box():
    store = RuleStore()
    store.set_box("box1", _rules("github.com", "Basic a"))
    store.remove_box("box1")
    assert store.headers_for("github.com") == {}
    assert store.box_count() == 0


def test_replacing_a_box_swaps_its_ruleset():
    store = RuleStore()
    store.set_box("b", _rules("github.com", "Basic a"))
    store.set_box("b", _rules("github.com", "Basic b"))
    assert store.headers_for("github.com") == {"Authorization": "Basic b"}
