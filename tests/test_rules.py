import pytest

from egress_auth_proxy.rules import headers_for_host, host_matches, parse_rules


def test_exact_host():
    assert host_matches("github.com", "github.com")
    assert not host_matches("github.com", "api.github.com")


def test_wildcard_host():
    assert host_matches("*.github.com", "api.github.com")
    assert host_matches("*.github.com", "codeload.github.com")
    assert host_matches("*.github.com", "a.b.github.com")
    assert not host_matches("*.github.com", "github.com")
    # Must not match a lookalike apex that merely ends in "github.com".
    assert not host_matches("*.github.com", "evilgithub.com")


def test_case_insensitive_and_trailing_dot():
    assert host_matches("GitHub.com", "github.com.")
    assert host_matches("*.GitHub.com", "API.github.com.")


def test_parse_and_apply():
    rules = parse_rules(
        [
            {
                "name": "github-api",
                "match_hosts": ["api.github.com"],
                "headers": [{"name": "Authorization", "type": "opaque", "value": "Bearer t"}],
            },
            {
                "name": "github",
                "match_hosts": ["github.com", "*.github.com"],
                "headers": [{"name": "Authorization", "value": "Basic abc"}],
            },
        ]
    )
    # api.github.com matches both rules; last wins.
    assert headers_for_host(rules, "api.github.com") == {"Authorization": "Basic abc"}
    assert headers_for_host(rules, "github.com") == {"Authorization": "Basic abc"}
    assert headers_for_host(rules, "example.com") == {}


@pytest.mark.parametrize(
    "bad",
    [
        "not-a-list",
        [{"match_hosts": "nope"}],
        [{"match_hosts": []}],
        [{"match_hosts": ["github.com"], "headers": [{"name": "X"}]}],
        [{"match_hosts": ["github.com"], "headers": "nope"}],
        ["not-an-object"],
    ],
)
def test_parse_rejects_malformed(bad):
    with pytest.raises(ValueError):
        parse_rules(bad)
