# egress-auth-proxy

A small MITM egress proxy that injects authentication headers into outbound
HTTP(S) traffic based on host-matching rules, pushed over a
**LangSmith-compatible control API**. The credential never lands in the client
environment — it rides only the proxy→upstream TLS leg, so a compromised or
untrusted client can *use* an upstream API through the proxy but cannot *read*
the token.

Originally built to give self-hosted [Open SWE](https://github.com/langchain-ai/open-swe)
Kubernetes sandboxes the same "no token on disk" GitHub auth that LangSmith's
managed sandbox proxy provides — without changing a line of Open SWE's existing
proxy-config client.

## Why

Many agent/sandbox runtimes hand a credential *to* the workload (an env var, a
git credential helper, a token file). Any code the workload runs — including a
prompt-injected agent or a malicious dependency — can then exfiltrate that
credential. This proxy inverts that: the workload makes ordinary,
**credential-free** requests (`git clone https://github.com/...`,
`GH_TOKEN=dummy gh ...`) and the proxy adds the real `Authorization` header on
the wire. Rotating the token means re-POSTing config; the workload is never
touched and never sees the secret.

## How it works

```
                       ┌─────────────────────────── pod / host ───────────────────────────┐
 orchestrator          │  client (agent)                    egress-auth-proxy               │
 ─────────────         │  HTTPS_PROXY=127.0.0.1:8080         :8080  data plane (MITM)        │
 PATCH  :8081 ─────────┼───────────────────────────────────▶:8081  control plane (rules)    │
 X-API-Key             │  git/gh/curl ──CONNECT──▶ :8080 ── inject Authorization ──▶ github  │
 {proxy_config:{...}}  │  (trusts the proxy CA)              (token only on this leg)        │
                       └───────────────────────────────────────────────────────────────────┘
```

- **Data plane** (`:8080`, loopback by default) — a [mitmproxy](https://mitmproxy.org)
  forward proxy. It terminates the client's TLS using its own CA, injects the
  configured headers on matching hosts, and forwards to the real upstream
  (verified normally). Non-matching hosts pass through untouched.
- **Control plane** (`:8081`) — a tiny aiohttp API. `PATCH
  /v2/sandboxes/boxes/{name}` sets the ruleset for a box; it is **write-only**
  (no endpoint echoes header values back) and **API-key protected**. Put this
  port where your orchestrator can reach it, and keep the API key out of the
  client's environment.

### Control API

`PATCH /v2/sandboxes/boxes/{name}` — header `X-API-Key: <key>`, body:

```json
{
  "proxy_config": {
    "rules": [
      { "name": "github-api", "match_hosts": ["api.github.com"],
        "headers": [{ "name": "Authorization", "type": "opaque", "value": "Bearer <token>" }] },
      { "name": "github", "match_hosts": ["github.com", "*.github.com"],
        "headers": [{ "name": "Authorization", "type": "opaque", "value": "Basic <b64>" }] }
    ]
  }
}
```

`match_hosts` supports exact (`github.com`) and left-wildcard (`*.github.com`)
patterns. `type: "opaque"` means the value is applied verbatim (the only type
LangSmith emits). `DELETE /v2/sandboxes/boxes/{name}` clears a box;
`GET /healthz` is an unauthenticated liveness probe.

## Quickstart

```bash
pip install -e ".[dev]"

# dev: no auth on the control plane, everything on loopback
EAP_ALLOW_NO_AUTH=true EAP_CONFDIR=./certs eap &

# point a client at it and trust the generated CA
export HTTPS_PROXY=http://127.0.0.1:8080 HTTP_PROXY=http://127.0.0.1:8080
export CURL_CA_BUNDLE=./certs/mitmproxy-ca-cert.pem

# configure a rule, then use the upstream credential-free
curl -sS -X PATCH localhost:8081/v2/sandboxes/boxes/dev \
  -H 'content-type: application/json' \
  -d '{"proxy_config":{"rules":[{"name":"gh","match_hosts":["api.github.com"],
       "headers":[{"name":"Authorization","value":"Bearer '"$GH_TOKEN"'"}]}]}}'
curl -sS https://api.github.com/user   # authenticated by the proxy
```

Or via Docker:

```bash
docker build -t egress-auth-proxy .
docker run --rm -p 8081:8081 -v "$PWD/certs:/certs" \
  -e EAP_CONTROL_API_KEY=changeme egress-auth-proxy
```

## Configuration

All via environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `EAP_CONTROL_API_KEY` | — | Control-plane API key. **Required** unless `EAP_ALLOW_NO_AUTH=true`. |
| `EAP_ALLOW_NO_AUTH` | `false` | Disable control-plane auth (local/dev only). |
| `EAP_DATA_HOST` | `127.0.0.1` | Data-plane bind host. Loopback keeps it same-pod-only. |
| `EAP_DATA_PORT` | `8080` | Data-plane (proxy) port. |
| `EAP_CONTROL_HOST` | `0.0.0.0` | Control-plane bind host. |
| `EAP_CONTROL_PORT` | `8081` | Control-plane (config API) port. |
| `EAP_CONFDIR` | `/certs` | mitmproxy confdir holding the CA. Generate per-pod and ephemeral. |
| `EAP_TENANCY` | `single` | `single` (sidecar) merges all boxes; `multi` (planned) resolves by source. |

The client must **trust the proxy CA** at `${EAP_CONFDIR}/mitmproxy-ca-cert.pem`.
Add it to the system trust store (`update-ca-certificates`) to cover
git/curl/gh, plus `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE` for tools that
ship their own trust store.

## Deployment shapes

- **Sidecar (single-tenant)** — one proxy per workload; the box name is just a
  label. This is the current, supported mode.
- **Central gateway (multi-tenant, planned)** — one proxy fronting many
  workloads, resolving the owning box from the connection source (pod IP / mTLS
  identity) before matching. The rule engine and control API are unchanged;
  only source→box resolution is added. This is the path toward a general
  credential-injecting egress gateway for *any* upstream API, not just GitHub.

## Security notes

- The data plane should stay on loopback (or an otherwise unreachable interface)
  so only intended workloads can route through it.
- The control-plane API key must **not** be present in the client's environment;
  keep it to the orchestrator and the proxy.
- The proxy holds a token in memory only; persist nothing. Treat the CA private
  key in the confdir as sensitive and generate it per-pod.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -vvv
```

## License

MIT — see [LICENSE](LICENSE).
