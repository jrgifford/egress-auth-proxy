"""egress-auth-proxy: a LangSmith-compatible MITM egress proxy.

Injects auth headers into outbound HTTP(S) traffic based on host-matching
rules pushed over a small control API. The credential never lands in the
client environment -- it rides only the proxy->upstream TLS leg.
"""

__version__ = "0.1.0"
