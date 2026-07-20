"""Addon entrypoint loaded by mitmproxy via ``mitmdump -s <this file>``.

mitmproxy imports this module and reads the module-level ``addons`` list.
"""

from egress_auth_proxy.addon import InjectAddon
from egress_auth_proxy.config import Config
from egress_auth_proxy.store import RuleStore

_config = Config.from_env()
_store = RuleStore(tenancy=_config.tenancy)

addons = [InjectAddon(_store, _config)]
