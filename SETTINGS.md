# Configuration Reference

Configuration is read from a **single file** in **TOML** or **YAML**. The format is chosen from the path’s extension:
`.yaml` / `.yml` → YAML; `.toml` and anything else (including a missing extension) → TOML. Pass the file path as the
positional `CONFIG` argument or via `HUGINN_CONFIG_PATH`:

```bash
huginn-proxy config.toml
huginn-proxy config.yaml
HUGINN_CONFIG_PATH=config.yaml huginn-proxy
```

Validate a config file without starting the proxy (like `nginx -t`):

```bash
huginn-proxy --validate config.toml
huginn-proxy --validate config.yaml
```

Print the validated, effective configuration as deterministic JSON:

```bash
huginn-proxy --print-effective-config config.toml
huginn-proxy --validate --print-effective-config config.yaml
```

`--print-effective-config` implies `--validate` and exits without starting the proxy. It includes
defaults, normalizations, and fallbacks, but replaces header values and CSP policy with
`<redacted>` and exposes certificate/key/CA paths only as configured/not-configured booleans.
Diagnostics go to stderr, leaving stdout as valid JSON suitable for `jq` or CI artifacts.

Configuration keys are strict at every nesting level. Unknown or misplaced keys are rejected
during startup, `--validate`, and hot reload instead of being silently ignored. This catches
common typos and YAML indentation mistakes; a failed reload keeps the currently active config.

**Hot reload:** dynamic sections update on SIGHUP or file-watcher trigger without dropping connections. Static sections
require a process restart — changes are logged as a warning and ignored. See [DEPLOYMENT.md](DEPLOYMENT.md) for the full
static/dynamic split.

---

## Top-level keys

In TOML, these bare keys must appear **before** any `[table]` header. In YAML, use a normal mapping; key order does not
matter.

| Key             | Type | Default | Description                                                                                                                                     |
|-----------------|------|---------|-------------------------------------------------------------------------------------------------------------------------------------------------|
| `preserve_host` | bool | `false` | Forward the original `Host` header from the client to the backend. When `false`, the request is forwarded with the backend address as its authority. **Dynamic** (hot-reloadable). |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
preserve_host = false
```

</td>
<td valign="top">

```yaml
preserve_host: false
```

</td>
</tr>
</tbody>
</table>

---

## `[listen]`

Network interfaces and socket options. **Static** — requires restart to change.

| Key                                 | Type             | Default | Description                                                                                                                                                |
|-------------------------------------|------------------|---------|--------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `port`                              | integer          | —       | Plain HTTP listen port (`1..=65535`). Omit to skip HTTP sockets. At least one of `port` or `port_tls` is required; they must not be equal.                  |
| `port_tls`                          | integer          | —       | HTTPS listen port (`1..=65535`). Omit to skip TLS sockets.                                                                                                  |
| `https_redirection`                 | bool             | `true` with both ports; otherwise `false` | Process-wide HTTP→HTTPS redirect policy. May only be written when both `port` and `port_tls` are set. With `true`, matched plaintext requests receive `301`; with `false`, HTTP is proxied. Static: restart required. |
| `ipv6`                              | bool             | `false` | Also bind IPv6 `::` when `address_v6` is omitted. IPv4 `0.0.0.0` is always bound unless `address_v4` lists specific addresses.                              |
| `address_v4`                        | array of strings | `0.0.0.0` | IPv4 bind addresses. Must not be empty. Must not mix `0.0.0.0` with other addresses.                                                                      |
| `address_v6`                        | array of strings | —       | IPv6 bind addresses. Used instead of the `ipv6` flag when set. Must not be empty. Must not mix `::` with other addresses. Bare (`::1`) and bracketed (`[::1]`) forms are accepted. |
| `tcp_backlog`                       | integer          | `4096`  | Kernel `listen(2)` backlog per socket. Increase under heavy connection bursts.                                                                                 |
| `proxy_protocol.mode`               | string           | `off`   | PROXY protocol handling (v1 and v2): `off`, `optional`, or `require`. See note below.                                                                          |
| `proxy_protocol.header_timeout_ms`  | integer          | `100`   | Milliseconds to wait for a PROXY header from a trusted peer (covers detection + full read). Only relevant when `proxy_protocol.mode` is `optional`/`require`. `<= 0` falls back to an internal 1 s timeout (not recommended). |

`https_redirection` applies only after host matching. An unknown host with no exact,
wildcard, or catch-all domain receives `421`, not a redirect. `Location` preserves the request
host, path, and query; it omits port `443` and writes any other `port_tls`. An empty matched host
receives `400` without `Location`. The redirect runs after the IP filter and before mTLS/rate
limiting.

> **`proxy_protocol.mode`** lets huginn recover the real client `(src_ip, src_port)` when it sits behind
> any L4 load balancer or ingress that prepends a [PROXY protocol](https://www.haproxy.org/download/2.0/doc/proxy-protocol.txt)
> header (HAProxy, nginx stream, AWS NLB, Envoy, Kubernetes L4 ingress controllers, …).
> The recovered address is used for `X-Forwarded-For`/`X-Forwarded-Port`
> (`X-Forwarded-Port` is the client **source** port), rate limiting, IP filtering, and logs.
>
> - `off` — never read a PROXY header; the peer is always the non-forgeable TCP socket peer.
> - `optional` — auto-detect: if a **trusted** peer sends a header, use it; otherwise serve the
>   connection as a direct client. One config works whether or not huginn is behind a proxy.
> - `require` — a **trusted** peer MUST send a valid header, else the connection is dropped.
>
> A header is honored **only** from peers listed in [`security.trusted_proxies`](#security)
> (anti-spoofing). With an empty `trusted_proxies`, `optional` degrades to `off` (no peer is trusted)
> and `require` drops every connection (fail-closed). Both the **binary (v2)** and **text (v1)**
> encodings are supported and auto-detected — v2 is what modern proxies emit (Traefik, Envoy, AWS
> NLB), v1 is the legacy HAProxy `send-proxy` line. A `LOCAL` (v2) or `UNKNOWN` (v1) header, and any
> non-IP address family (AF_UNIX/AF_UNSPEC), fall back to the TCP socket peer. This is **static** —
> changing it requires a restart.
>
> **`proxy_protocol.header_timeout_ms`** bounds how long a trusted peer's connection can sit in the
> accept path waiting for the PROXY header. A legitimate L4 proxy sends it in the very first write,
> so the default (100 ms) is generous; it exists mainly to bound a trusted-but-slow-or-hostile peer,
> not to accommodate normal latency.

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[listen]
port = 80
port_tls = 443
ipv6 = true
# tcp_backlog = 4096

[listen.proxy_protocol]
# mode = "off"  # off | optional | require
# header_timeout_ms = 100
```

</td>
<td valign="top">

```yaml
listen:
  port: 80
  port_tls: 443
  ipv6: true
  # tcp_backlog: 4096
  proxy_protocol:
    # mode: off  # off | optional | require
    # header_timeout_ms: 100
```

</td>
</tr>
</tbody>
</table>

---

## `[[backends]]`

Backend servers for forwarding. Repeat the header for each backend. **Optional** — omitting all backends is valid; requests then return **421** (host matches no domain), **404** (domain matched but no route prefix matches), or **502** (a matching route references a backend with no healthy candidate). **Dynamic** (hot-reloadable).

| Key            | Type   | Default           | Description                                                                                                                        |
|----------------|--------|-------------------|------------------------------------------------------------------------------------------------------------------------------------|
| `address`      | string | —                 | `host:port` of the backend. Used as the pool key — must match exactly what routes reference.                                       |
| `http_version` | string | `null`            | Protocol to use when connecting to this backend. `"http11"`, `"http2"`, or `"preserve"` (negotiate based on what the client used). When unset, the effective default is `preserve` for HTTPS clients and `http11` for plain-HTTP clients. |
| `health_check` | table  | `null` (off)     | Optional active health probe. When set, the proxy tracks per-upstream health and returns **502** to clients when the backend is marked unhealthy. Omit the key entirely to leave the backend unprobed (always treated as healthy). Note: an **empty table** (`health_check = {}`) does *not* mean "off" — it enables a TCP probe with default thresholds. See [`[backends.health_check]`](#backendshealth_check) below. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[[backends]]
address = "backend-a:9000"
http_version = "preserve"

[[backends]]
address = "backend-b:9000"
http_version = "http11"
```

</td>
<td valign="top">

```yaml
backends:
  - address: "backend-a:9000"
    http_version: preserve
  - address: "backend-b:9000"
    http_version: http11
```

</td>
</tr>
</tbody>
</table>

### `[backends.health_check]`

Optional. **Dynamic** (hot-reloadable). If absent, the backend is always treated as healthy for the gate (no background task).

| Key                    | Type   | Default  | Description |
|------------------------|--------|----------|-------------|
| `type`                 | string | `tcp`    | `tcp` (TCP 3-way handshake to `address`) or `http` (HTTP/1.1 `GET` to `http://{address}{path}`; plain HTTP only, no TLS to upstream). |
| `path`                 | string | —        | Required when `type = "http"`: must start with `/` (e.g. `/` or `/ready`). Ignored for `tcp`. |
| `expected_status`      | int    | `200`    | For `http` only: response status must match (e.g. `200`, `204`). |
| `interval_secs`        | int    | `10`     | Time between probes. |
| `timeout_secs`         | int    | `5`      | Per-probe budget (must be ≤ `interval_secs`). Encompasses connect, request, and body drain for `http`. |
| `unhealthy_threshold`  | int    | `3`      | Consecutive failed probes before marking upstream unhealthy. |
| `healthy_threshold`    | int    | `2`      | Consecutive successful probes before marking upstream healthy again. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[[backends]]
address = "app:8080"
http_version = "http11"
# HTTP GET http://app:8080/ready must return 200
health_check = { type = "http", path = "/ready", expected_status = 200 }
```

</td>
<td valign="top">

```yaml
backends:
  - address: "app:8080"
    http_version: http11
    health_check:
      type: http
      path: /ready
      expected_status: 200
```

</td>
</tr>
</tbody>
</table>

---

## `[[domains]]`

Domain entries group a TLS certificate with its path-based routes. Each entry handles one
hostname (or wildcard), or acts as a catch-all. **Dynamic** (hot-reloadable). **Optional** —
omitting all domains is valid; the proxy binds but returns **421 (Misdirected Request)** for all
requests, since no host can match.

The request host is resolved from the HTTP-layer authority for **all** protocol versions —
`:authority` (HTTP/2) or absolute-form target → `Host` header (RFC 7230 §5.4) — exactly like
nginx/Traefik. TLS SNI is **not** used for routing; it only selects the certificate at the TLS
layer (and drives `sni_strict`). This keeps routing correct for coalesced HTTP/2 connections,
where one TLS session is reused across origins under the same certificate and each request
carries its own `:authority`.

Host matching order, against that resolved host:
1. Exact match — `"api.example.com"`
2. Wildcard match — `"*.example.com"` (one level only; does not match `a.b.example.com`)
3. **Catch-all** — the entry with no `host` key, if present. Matches any host, including IP
   literals (`127.0.0.1`, `::1`) and `localhost`. Mirrors a Traefik router with no `Host()`
   rule.
4. No match → HTTP 421 (Misdirected Request).

Host matching is **case-insensitive**, and a trailing `.` (the DNS root label; `api.example.com.`
and `api.example.com` name the same domain) is discarded: `host` values are lowercased and have
a trailing dot stripped at load, and the same two normalizations are applied to the resolved
request host and to the TLS SNI. The config is rejected at load if two domains share the same
`host` after normalization (so `api.example.com` and `api.example.com.` count as the same host
and collide as a duplicate), if a `host` normalizes to empty (a bare `"."`), or if more than one
catch-all (host-less) domain is defined.

`X-Forwarded-Host` sent to the backend mirrors this resolved routing host (never a
client-supplied `X-Forwarded-Host`), so it always agrees with the backend the request reaches.

Because routing follows the request authority rather than SNI, a reused (coalesced) HTTP/2
connection can in principle carry a request for a host served by a *different* certificate.
Huginn rejects that with **`421 Misdirected Request`**, always — the same default protection
nginx and Apache `mod_http2` apply (RFC 9110 §15.5.20 / RFC 7540 §9.1.2). The check is on a
TLS connection that presented an SNI: if the request's resolved host is not covered by the
**same certificate** the SNI selected, it gets 421. It compares certificate coverage, **not**
literal `authority == SNI`, so legitimate coalescing keeps working — a shared wildcard entry
(`api`/`docs.example.com` under `*.example.com`) or distinct `[[domains]]` pointing at the same
SAN cert file both resolve to the same certificate and are allowed. It is not configurable: it
only fires on genuinely cross-certificate requests, so there is no legitimate traffic to exempt.
Plain HTTP and TLS connections without SNI are unaffected (there is no certificate scope to
enforce).

**TLS certificate selection** is independent of routing and driven by SNI:
- SNI matches an exact/wildcard domain → that domain's cert.
- No SNI (IP clients, RFC 6066) or SNI matches nothing → the **default certificate**, i.e. the
  cert on the catch-all (`host`-less) entry. Equivalent to Traefik's `defaultCertificate`.
- Unknown/absent SNI with no default cert → rejected with TLS `unrecognized_name` (nothing to
  serve).
- For strict hostname enforcement, set `[tls.options].sni_strict = true` (see below). This is
  full parity with Traefik's `sniStrict: true`: the default-cert fallback is disabled for
  **both** unmatched-hostname SNI **and** no-SNI connections, so IP-literal HTTPS clients (and
  any client that omits SNI) are rejected with `unrecognized_name`. Leave it `false` (default)
  if you need IP-literal access or no-SNI clients to keep working via the default cert.

| Key         | Type   | Default | Description                                                                                      |
|-------------|--------|---------|--------------------------------------------------------------------------------------------------|
| `host`      | string | `null`  | Domain pattern for host matching: exact (`api.example.com`) or single-level wildcard (`*.example.com`). Normalized at load: lowercased, trailing `.` stripped. **Omit for a catch-all** that matches any host; when TLS is enabled, its required cert is the TLS default certificate. |
| `cert_path` | string | `null`  | Path to the TLS certificate PEM file. Required on every domain, including the catch-all, whenever `listen.port_tls` is set. May be omitted only for HTTP-only configurations. Multiple domains may reference the same certificate. |
| `key_path`  | string | `null`  | Path to the TLS private key PEM file. Required with `cert_path`; both may be omitted only in HTTP-only configurations. |
| `client_ca_path` | string | `null` | Path to a client-CA bundle PEM file. When set, this domain requires **mutual TLS**: clients must present a certificate signed by one of these CAs. Requires `cert_path`/`key_path`. Hot-reloadable per-domain. |
| `headers`   | table  | —       | Domain-level header manipulation. Merged between global and route-level headers.                 |
| `security`  | table  | —       | Per-domain security overrides (`ip_filter`, `rate_limit`, `headers`). See [`[domains.security]`](#domainssecurity) below. |
| `fingerprinting` | bool | `null` (inherit) | Domain-level fingerprint-header **injection** gate. Resolved per route as `route.or(domain).unwrap_or(true)`. Controls header injection only; capture is the static global `[fingerprint]`. |
| `routes`    | array  | `[]`    | Path-based routing rules scoped to this domain. Same fields as the former `[[routes]]` entries.  |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[[domains]]
host = "api.example.com"
cert_path = "/config/certs/api.crt"
key_path  = "/config/certs/api.key"

  [[domains.routes]]
  prefix = "/v2"
  backend = "api-backend:9000"
  fingerprinting = true

  [[domains.routes]]
  prefix = "/"
  backend = "web-backend:8080"

[[domains]]
host = "*.example.com"
cert_path = "/config/certs/wildcard.crt"
key_path  = "/config/certs/wildcard.key"

  [[domains.routes]]
  prefix = "/"
  backend = "web-backend:8080"
```

</td>
<td valign="top">

```yaml
domains:
  - host: "api.example.com"
    cert_path: "/config/certs/api.crt"
    key_path:  "/config/certs/api.key"
    routes:
      - prefix: "/v2"
        backend: "api-backend:9000"
        fingerprinting: true
      - prefix: "/"
        backend: "web-backend:8080"

  - host: "*.example.com"
    cert_path: "/config/certs/wildcard.crt"
    key_path:  "/config/certs/wildcard.key"
    routes:
      - prefix: "/"
        backend: "web-backend:8080"
```

</td>
</tr>
</tbody>
</table>

**Catch-all example** — one host-less entry serves any host (handy for local/IP access or a
default site). Its cert becomes the TLS default certificate:

```yaml
domains:
  # No `host:` → matches localhost, 127.0.0.1, ::1, or any other host.
  - cert_path: "/config/certs/server.crt"
    key_path:  "/config/certs/server.key"
    routes:
      - prefix: "/"
        backend: "web-backend:8080"
```

### Scope & override summary

Where each policy can be set (**global** `[security]`/`[headers]` → **domain** `[domains.*]` →
**route** `[domains.routes.*]`) and how a more specific scope combines with the parent:

| Policy | Global | Domain | Route | How it overrides |
|---|:---:|:---:|:---:|---|
| `ip_filter` (ACL) | ✅ | ✅ | ✅ | **Whole-block replace** — most specific scope wins entirely. Route filter checked after route match. |
| `rate_limit` (incl. `limit_by`) | ✅ | ✅ | ✅ | **Whole-block replace** — most specific scope wins entirely. |
| `security.headers` (HSTS/CSP/custom) | ✅ | ✅ | ✅ | **Whole-block replace** — most specific scope wins entirely. |
| `[headers]` (add/remove request/response) | ✅ | ✅ | ✅ | **Additive cascade** — all scopes accumulate; per header name the most specific wins. |
| `fingerprinting` (header injection) | — | ✅ | ✅ | `route.or(domain).unwrap_or(true)`. Capture itself is the static global `[fingerprint]`. |
| `trusted_proxies` (client-IP from XFF) | ✅ | ❌ | ❌ | Global only — network-topology property, not overridable per scope. |
| `max_connections` | ✅ | ❌ | ❌ | Process-level (static); global only. |

**Whole-block replace** means the block is taken as a unit: a partial override drops the parent's
other keys (e.g. a route `rate_limit` without `enabled = true` disables the limit for that route).
Re-state every key you want to keep. The proxy logs a non-fatal `WARN` (boot, `--validate`, and
every hot reload) when an override drops a parent-enabled protection. See
[`[domains.security]`](#domainssecurity), [`[domains.routes.security]`](#domainsroutessecurity),
and [Header manipulation vs. security headers](#header-manipulation-vs-security-headers).

### `[domains.routes]`

Path-prefix routing rules scoped to the parent domain. Longest prefix wins; declaration
order does not matter within a domain.

| Key                    | Type   | Default | Description                                                                                                                                                                                    |
|------------------------|--------|---------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `prefix`               | string | —       | URL path prefix to match. Use `"/"` as a catch-all.                                                                                                                                            |
| `backend`              | string | —       | Backend address to forward to. Must match a `[[backends]].address` exactly.                                                                                                                    |
| `fingerprinting`       | bool   | inherit | Inject TLS/HTTP fingerprint headers (`x-tls-ja4*`, `x-http2-akamai`, `x-tcp-p0f`) for this route. Unset inherits the domain's `fingerprinting`, then the built-in default `true`.            |
| `force_new_connection` | bool   | `false` | Bypass the connection pool — opens a fresh TCP+TLS connection per request.                                                                                                                     |
| `replace_path`         | string | `null`  | Path prefix replacement. Empty string (`""`) strips the prefix. Absent = forward as-is.                                                                                                       |
| `security`             | table  | —       | Per-route security overrides (`ip_filter`, `rate_limit`, `headers`). Each present sub-block **fully replaces** the domain-effective policy for this route. See [`[domains.routes.security]`](#domainsroutessecurity) below. |
| `headers`              | table  | —       | Per-route header manipulation (add/remove). Applied after global and domain-level headers (additive cascade — see [Header manipulation vs. security headers](#header-manipulation-vs-security-headers)). |

### `[domains.routes.security]`

Per-route security policy. Mirrors [`[domains.security]`](#domainssecurity) one level deeper:
each sub-block (`ip_filter`, `rate_limit`, `headers`), **when present, fully replaces** the
domain-effective policy for this route (whole-block replace — **not** a field-level merge). A
sub-block you omit inherits the domain-effective (or global) policy. Security policy lives under
`security` at every scope — global (`[security]`), domain (`[domains.security]`), and route — so
the path is consistent.

> **Footgun:** because the block is replaced wholesale, a *partial* override silently drops the
> sibling keys of the policy it replaces. For example, a route `rate_limit` that sets only
> `requests_per_second` (without `enabled = true`) **disables** the limit for that route, because
> the unset `enabled` defaults to `false`. The proxy emits a non-fatal `warn!` at load and on every
> hot reload when an override drops a protection the parent had enabled (e.g. `WARN ... headers
> override drops parent-enabled protections [CSP]`). Re-state every key you want to keep.

| Key          | Type  | Default | Description                                                                                                      |
|--------------|-------|---------|------------------------------------------------------------------------------------------------------------------|
| `ip_filter`  | table | —       | IP ACL for this route. Replaces the domain/global `ip_filter`. Same fields as [`[security.ip_filter]`](#securityip_filter). Checked after route match (router-level ACL). |
| `rate_limit` | table | —       | Rate limit policy for this route. Replaces the domain/global `rate_limit`. Same fields as [`[security.rate_limit]`](#securityrate_limit). |
| `headers`    | table | —       | Security headers for this route. Replaces the domain/global `security.headers`. Same fields as [`[security.headers]`](#securityheaders). |

### `[domains.security]`

Per-domain security policy. Each sub-block, **when present, fully replaces** the matching
global `[security]` policy for this domain (whole-block replace — not a field-level merge), and
can also *disable* a globally-enabled policy (e.g. `ip_filter.mode = "disabled"` or
`rate_limit.enabled = false`). A sub-block you omit inherits the global policy. `max_connections`
is global only (process-level) and is not part of this block.

| Key          | Type  | Default | Description                                                                                                   |
|--------------|-------|---------|---------------------------------------------------------------------------------------------------------------|
| `ip_filter`  | table | —       | IP ACL for this domain. Replaces global [`[security.ip_filter]`](#securityip_filter) when present.            |
| `rate_limit` | table | —       | Rate limit policy for this domain. Replaces global [`[security.rate_limit]`](#securityrate_limit) when present. A per-route `[domains.routes.security.rate_limit]` then replaces this domain-effective policy for that route (whole-block, not a merge). |
| `headers`    | table | —       | Security headers for this domain. Replaces global [`[security.headers]`](#securityheaders) when present.      |

Precedence is **global → domain → route** for all three policies (`ip_filter`, `rate_limit`,
`headers`): the most specific scope that sets a block wins **entirely** (whole-block replace, no
field merge). Rate limiters are keyed per domain, so the same route prefix under two domains is
tracked independently. `fingerprinting` (header injection) follows the same precedence:
`route.or(domain).unwrap_or(true)`.

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[[domains]]
host = "api.example.com"
cert_path = "/config/certs/api.crt"
key_path  = "/config/certs/api.key"

  [[domains.routes]]
  prefix = "/"
  backend = "api-backend:9000"

  # Only this domain: allowlist + tighter rate limit + its own HSTS.
  [domains.security.ip_filter]
  mode = "allowlist"
  allowlist = ["10.0.0.0/8"]

  [domains.security.rate_limit]
  enabled = true
  requests_per_second = 50
  burst = 100

  [domains.security.headers.hsts]
  enabled = true
  max_age = 63072000
```

</td>
<td valign="top">

```yaml
domains:
  - host: "api.example.com"
    cert_path: "/config/certs/api.crt"
    key_path:  "/config/certs/api.key"
    routes:
      - prefix: "/"
        backend: "api-backend:9000"
    security:
      ip_filter:
        mode: "allowlist"
        allowlist: ["10.0.0.0/8"]
      rate_limit:
        enabled: true
        requests_per_second: 50
        burst: 100
      headers:
        hsts:
          enabled: true
          max_age: 63072000
```

</td>
</tr>
</tbody>
</table>

### `[domains.headers]`

Domain-level header manipulation. Applied after global `[headers]` and before
route-level `[domains.routes.headers]`. Same shape as [`[headers]`](#headers).

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[[domains]]
host = "api.example.com"
cert_path = "/config/certs/api.crt"
key_path  = "/config/certs/api.key"

[domains.headers.response]
add = [
  { name = "Strict-Transport-Security", value = "max-age=31536000" },
  { name = "Content-Security-Policy",   value = "default-src 'self'" },
]

  [[domains.routes]]
  prefix = "/v2"
  backend = "api-backend:9000"

  [domains.routes.headers.request]
  add = [{ name = "X-API-Version", value = "2" }]
```

</td>
<td valign="top">

```yaml
domains:
  - host: "api.example.com"
    cert_path: "/config/certs/api.crt"
    key_path:  "/config/certs/api.key"
    headers:
      response:
        add:
          - name: "Strict-Transport-Security"
            value: "max-age=31536000"
          - name: "Content-Security-Policy"
            value: "default-src 'self'"
    routes:
      - prefix: "/v2"
        backend: "api-backend:9000"
        headers:
          request:
            add:
              - name: "X-API-Version"
                value: "2"
```

</td>
</tr>
</tbody>
</table>

---

## `[headers]`

Global header manipulation applied to every request/response. **Dynamic** (hot-reloadable).

> **Validation:** header names are case-insensitive and `add` uses last-wins semantics, so listing
> the same name twice in one `add` list (per scope, per request/response), or adding and removing the
> same name in one block, emits a non-fatal warning during `--validate`, startup, and reload. The
> same duplicate check applies to `[security.headers].custom`. Overriding the same header across
> scopes (global → domain → route) is intentional and is not warned.

### `[headers.request]`

| Key      | Type                     | Default | Description                                                            |
|----------|--------------------------|---------|------------------------------------------------------------------------|
| `add`    | array of `{name, value}` | `[]`    | Headers to add to the upstream request. Overwrites if already present. |
| `remove` | array of strings         | `[]`    | Header names to remove from the upstream request.                      |

### `[headers.response]`

| Key      | Type                     | Default | Description                                      |
|----------|--------------------------|---------|--------------------------------------------------|
| `add`    | array of `{name, value}` | `[]`    | Headers to add to the client response.           |
| `remove` | array of strings         | `[]`    | Header names to remove from the client response. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[headers.request]
remove = ["X-Forwarded-Server"]
add = [
    { name = "X-Proxy-Name", value = "huginn-proxy" },
]

[headers.response]
remove = ["Server", "X-Powered-By"]
add = [
    { name = "X-Proxy", value = "huginn-proxy" },
]
```

</td>
<td valign="top">

```yaml
headers:
  request:
    remove:
      - "X-Forwarded-Server"
    add:
      - name: "X-Proxy-Name"
        value: "huginn-proxy"
  response:
    remove:
      - "Server"
      - "X-Powered-By"
    add:
      - name: "X-Proxy"
        value: "huginn-proxy"
```

</td>
</tr>
</tbody>
</table>

### Header manipulation vs. security headers

There are two header mechanisms with **different override semantics** — this is intentional:

- **`[headers]` (add/remove), the additive cascade.** Global → domain → route are applied in
  order and **accumulate**; for a given header name the most specific scope wins (last-writer).
  Nothing is "replaced wholesale" — a route adding `X-API-Version` does not wipe a global
  `X-Proxy` header. This mirrors **chaining `headers` middlewares in Traefik**, where each
  middleware in the chain runs in turn.
- **`security.headers` (HSTS/CSP/custom), whole-block replace.** Like the other security policies
  (`ip_filter`, `rate_limit`), the most specific scope that sets a `security.headers` block
  replaces the parent's block **entirely** (see [`[domains.routes.security]`](#domainsroutessecurity)).

Rule of thumb: `[headers]` is for free-form request/response header plumbing (cascades);
`security.headers` is a security *policy* (replaced as a unit, audited for partial-override drops).

---

## `[tls]`

TLS termination options. **Static** — requires restart to change. Certificates are configured per
domain under `[[domains]]`. `[tls]` is optional when `listen.port_tls` is set: omitting it fills
the same defaults as an empty `[tls]` (including ALPN `["h2", "http/1.1"]` if `alpn` is omitted).
`[tls]` without `listen.port_tls` is an error.

| Key    | Type             | Default | Description                                                                                                 |
|--------|------------------|---------|-------------------------------------------------------------------------------------------------------------|
| `alpn` | array of strings | `["h2", "http/1.1"]` when `port_tls` is set and the key is omitted; otherwise as written (including `[]`) | ALPN protocols to advertise. An explicit empty list disables ALPN. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[tls]
alpn = ["h2", "http/1.1"]
```

</td>
<td valign="top">

```yaml
tls:
  alpn:
    - "h2"
    - "http/1.1"
```

</td>
</tr>
</tbody>
</table>

### `[tls.options]`

| Key                 | Type             | Default          | Description                                                |
|---------------------|------------------|------------------|------------------------------------------------------------|
| `versions`          | array of strings | `[]` (empty)     | Allowed TLS versions. Values: `"1.2"`, `"1.3"`. Applied to the TLS stack. Empty means no restriction (both). Mutually exclusive with `min_version`/`max_version`. |
| `min_version`       | string           | `null`           | Minimum TLS version (`"1.2"` or `"1.3"`). Applied to the TLS stack. Mutually exclusive with an explicit `versions` list. |
| `max_version`       | string           | `null`           | Maximum TLS version (`"1.2"` or `"1.3"`). Applied to the TLS stack. Mutually exclusive with an explicit `versions` list. |
| `cipher_suites`     | array of strings | all supported    | Ordered cipher suites, most preferred first. Restrict to tighten security posture. Applied to the TLS stack. A list replaces the defaults, so it must cover every enabled TLS version — see note below. Unknown names fail at config parse. |
| `curve_preferences` | array of strings | `[]` (empty)     | Key-exchange groups (curves) the TLS stack may negotiate. Applied exactly: only the listed groups are offered. Empty keeps the provider defaults — see note below. Valid: `"X25519MLKEM768"`, `"SECP256R1MLKEM768"`, `"SECP384R1MLKEM1024"`, `"X25519"`, `"secp256r1"`, `"secp384r1"`, `"MLKEM768"`, `"MLKEM1024"`. Unknown names fail at config parse. |
| `sni_strict`        | bool             | `false`          | When `true`, disable the default-cert fallback entirely (full parity with Traefik's `sniStrict`): reject (`unrecognized_name`) both a TLS connection whose SNI matches no domain cert **and** a connection that sends no SNI (IP-literal clients). When `false`, both fall back to the default cert. Production hardening against unknown-hostname / no-SNI access. |

> **TLS versions are enforced.** `versions` (or `min_version`/`max_version`) restrict the versions
> the acceptor offers: e.g. `min_version = "1.3"` refuses TLS 1.2 handshakes. Leaving all three unset
> (the default) allows 1.2 **and** 1.3, i.e. rustls' safe defaults. Pick **one** of the two forms: a
> config that sets both an explicit `versions` list and a bound is rejected at load.

> **Cipher suites must cover every enabled version.** An explicit `cipher_suites` list replaces the
> defaults instead of narrowing them, so listing only `TLS13_*` suites while TLS 1.2 is still enabled
> would advertise 1.2 with nothing to negotiate and fail every 1.2 handshake. That config is rejected
> at load: either add a `TLS_ECDHE_*` suite or exclude 1.2 with `min_version = "1.3"`.

> **Note on `curve_preferences`:** leaving it **empty** (the default) keeps the provider's safe
> defaults, which lead with the post-quantum hybrid group `X25519MLKEM768`. A non-empty list applies
> **exactly** those groups in order, so if you set one, keep a PQ hybrid first — otherwise you silently
> drop post-quantum protection. `secp521r1` is **not** available as a key-exchange group with the
> aws-lc-rs provider and is rejected at load.
>
> - **Post-quantum groups:** hybrids `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`
>   (classical curve + ML-KEM; safe even if ML-KEM were broken), and pure `MLKEM768` / `MLKEM1024`
>   (ML-KEM only, no classical component; `MLKEM1024` is the CNSA 2.0 level). Pure ML-KEM is opt-in
>   only and few clients offer it, so keep a hybrid and a classical curve alongside it.
> - **TLS 1.3 only:** every post-quantum group is negotiated under TLS 1.3 only. With TLS 1.2 enabled,
>   the list must include at least one classical curve (`X25519`, `secp256r1`, `secp384r1`); a
>   PQ-only list is rejected at load. For a PQ-only list, exclude 1.2 with `min_version = "1.3"`.
> - **Order:** the list decides *which* groups are allowed, not which one wins. Among the groups both
>   sides allow, rustls picks by its own fixed ranking (post-quantum first, then `secp384r1`, then
>   `X25519`/`secp256r1`, ties broken by the client's order). To steer the outcome, add or remove groups.

> **Misdirected requests (HTTP 421)** are handled automatically and are not configurable. On a
> coalesced HTTP/2 connection, any request whose host is served by a different certificate than
> the connection's SNI selected is rejected with `421 Misdirected Request` — the same default
> behaviour as nginx and Apache `mod_http2`. Hosts sharing one certificate (wildcard or SAN)
> still coalesce. See the `[[domains]]` section above.

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[tls.options]
versions = ["1.2", "1.3"]
cipher_suites = [
    "TLS13_AES_128_GCM_SHA256",
    "TLS13_AES_256_GCM_SHA384",
    "TLS13_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
]
curve_preferences = ["X25519MLKEM768", "SECP256R1MLKEM768", "X25519", "secp256r1", "secp384r1"]
sni_strict = false   # set true in production to reject unknown-hostname SNI
```

</td>
<td valign="top">

```yaml
tls:
  options:
    versions:
      - "1.2"
      - "1.3"
    cipher_suites:
      - "TLS13_AES_128_GCM_SHA256"
      - "TLS13_AES_256_GCM_SHA384"
      - "TLS13_CHACHA20_POLY1305_SHA256"
      - "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
      - "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    curve_preferences:
      - "X25519MLKEM768"
      - "SECP256R1MLKEM768"
      - "X25519"
      - "secp256r1"
      - "secp384r1"
    sni_strict: false   # set true in production to reject unknown-hostname SNI
```

</td>
</tr>
</tbody>
</table>

### Mutual TLS (mTLS)

Client authentication is **per-domain**, configured with `client_ca_path` on each
`[[domains]]` entry (see [`[[domains]]`](#domains)) — there is no listener-wide
`[tls.client_auth]` setting. A domain that sets `client_ca_path` requires clients to
present a certificate signed by that CA; domains without it do not. Because the
client verifier is bound to each domain's own TLS config, one listener can mix mTLS
and public domains. mTLS domains never resume a session (the client certificate is
re-verified on every connection).

Because the verifier belongs to the domain that the **SNI** selected, an mTLS domain is
only reachable over a TLS session established for that same `[[domains]]` entry. A request
whose `Host` names an mTLS domain is rejected with **421** when it arrives over plaintext,
without SNI, or over a session opened with another domain's SNI — even if both domains
share the same certificate file, since that session never faced the client verifier.
Requests coalesced under a single wildcard mTLS entry are unaffected: they were verified by
that entry's own config. Rejections are counted as
`huginn_errors_total{error_type="mutual_tls_host_inconsistency"}`.

> **A domain with `client_ca_path` never falls back to a config without a client verifier.**
> The 421 rule above is derived from the configuration, so it assumes the domain's certificate
> is actually being served. If that certificate fails to load (bad or missing PEM, empty
> `client_ca_path` bundle), the domain does **not** fall back to the default certificate, which
> carries no verifier: its handshakes are rejected with `unrecognized_name` instead. This holds
> at startup and on reload, and does not depend on `sni_strict`. A failure that leaves a
> last-good config with client auth already loaded keeps it, verifier included. Either way the
> domain is reported by `tls_cert_reload_total{result="error"}` and an `error`-level log.

> **Client certificates are not checked for revocation.** There is no CRL or OCSP support: a
> client certificate is accepted while its chain verifies and it has not expired, even if its
> CA revoked it. Keep client certificates short-lived. To cut access off now, remove the issuing
> CA from the domain's `client_ca_path` bundle and reload — it takes effect on the next
> connection, since mTLS domains never resume a session, though it revokes every client under
> that CA.

### `[tls.session_resumption]`

Resumption uses **stateless TLS session tickets only** — there is no server-side
session cache. mTLS domains never resume regardless of this setting.

| Key            | Type    | Default | Description                                                                                      |
|----------------|---------|---------|--------------------------------------------------------------------------------------------------|
| `enabled`      | bool    | `true`  | Issue stateless session tickets so non-mTLS clients can resume without a full handshake.         |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[tls.session_resumption]
enabled = true
```

</td>
<td valign="top">

```yaml
tls:
  session_resumption:
    enabled: true
```

</td>
</tr>
</tbody>
</table>

---

## `[fingerprint]`

Feature flags for passive fingerprinting. **Static** — eBPF programs are loaded at startup.

| Key            | Type    | Default | Description                                                                                                                                                |
|----------------|---------|---------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `tls_enabled`  | bool    | `true`  | Extract TLS (JA4) fingerprints and inject `x-tls-ja4*` headers.                                                                                     |
| `http_enabled` | bool    | `true`  | Extract HTTP/2 (Akamai) fingerprints and inject `x-http2-akamai`. Runs on HTTPS and on plaintext HTTP/2 (h2c prior knowledge). HTTP/1.1 is not fingerprinted. |
| `tcp_enabled`  | bool    | `false` | Extract TCP SYN (p0f-style) fingerprints via eBPF/XDP and inject `x-tcp-p0f` header. Requires the `ebpf-tcp` build feature and Linux kernel ≥ 5.11. |
| `max_capture`  | integer | `65536` | Maximum bytes captured per HTTP/2 connection for fingerprinting.                                                                                           |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[fingerprint]
tls_enabled = true
http_enabled = true
tcp_enabled = false
max_capture = 65536
```

</td>
<td valign="top">

```yaml
fingerprint:
  tls_enabled: true
  http_enabled: true
  tcp_enabled: false
  max_capture: 65536
```

</td>
</tr>
</tbody>
</table>

---

## `[logging]`

**Static** — logger is initialized once at startup.

| Key           | Type   | Default  | Description                                                                                                           |
|---------------|--------|----------|-----------------------------------------------------------------------------------------------------------------------|
| `level`       | string | `"info"` | Log level: `"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"`. Overridable with the `RUST_LOG` environment variable. |
| `show_target` | bool   | `false`  | Include the Rust module path in log lines (useful for debugging).                                                     |

Routine TLS client noise (peer abort or reset, non-TLS bytes) logs at `debug`. An unmatched SNI logs at
`info`, because it usually means a domain is missing from the config rather than a client misbehaving.
Handshake timeouts and cert/mTLS failures stay at `warn`. All of them increment
`huginn_tls_handshake_errors_total{error_type=...}`, so the demoted causes remain visible in metrics — see
`TELEMETRY.md`.

The `huginn-net-tls` target is off by default, because it logs a JA4 parse `error` for every
non-TLS byte that reaches the TLS port. It is a default rather than a hard filter: `RUST_LOG`
replaces the whole filter, so `RUST_LOG=info,huginn_net_tls=debug` brings those events back.

When the proxy becomes ready, `info` logs one safe effective-config summary containing listener,
domain, route, backend, trusted-proxy and max-connection counts plus key feature flags. At `debug`,
it also logs the complete `EffectiveConfigView` as compact JSON. The debug view uses the same
redaction rules as `--print-effective-config`; it can expose routing/network topology but never
header values, CSP policy contents, or certificate/key/CA paths.

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[logging]
level = "info"
show_target = false
```

</td>
<td valign="top">

```yaml
logging:
  level: "info"
  show_target: false
```

</td>
</tr>
</tbody>
</table>

---

## `[telemetry]`

Metrics server and OpenTelemetry settings. **Static** — the metrics listener binds at startup.

| Key              | Type    | Default  | Description                                                                                                                       |
|------------------|---------|----------|-----------------------------------------------------------------------------------------------------------------------------------|
| `metrics_port`   | integer | `null`   | Port for the Prometheus metrics + health-check HTTP server. Omit to disable. Endpoints: `/metrics`, `/health`, `/ready`, `/live`. |
| `otel_log_level` | string  | `"warn"` | OpenTelemetry SDK internal log level. Does not affect application logs.                                                           |
| `health_format`  | string  | `"json"` | Body of `/health`, `/ready`, `/live`, and observability 404/500. `"json"` is `{"status":…,"reason":…}`; `/ready` 200 is `{"status":"serving"}`. `"text"` is a single token with no trailing newline (`SERVING` when `/ready` is 200). For load balancers that match the body and ignore the status code. `/metrics` is never affected. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[telemetry]
metrics_port = 9090
otel_log_level = "warn"
health_format = "json"
```

</td>
<td valign="top">

```yaml
telemetry:
  metrics_port: 9090
  otel_log_level: "warn"
  health_format: json
```

</td>
</tr>
</tbody>
</table>

---

## `[reload]`

Filesystem-watch / hot-reload controls. **Static** — read once at startup; changing these requires a restart. Reloading
via `SIGHUP` works regardless of this section.

When watching is enabled, the proxy watches the config file and the TLS certificate/key files and applies changes without
dropping connections. A burst of writes is coalesced into a single reload once changes have been quiet for `debounce_secs`.

| Key             | Type    | Default | Description                                                                                                        |
|-----------------|---------|---------|------------------------------------------------------------------------------------------------------------------|
| `watch`         | bool    | `true`  | Watch the config file and TLS cert/key files, hot-reloading them on change.                                        |
| `debounce_secs` | integer | `60`    | Seconds a file must be quiet before a detected change is applied (trailing-edge debounce). Only used when `watch = true`. |

> **Note:** These settings live only in the config file. There is no CLI flag or environment variable for them.

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[reload]
watch = true
debounce_secs = 60
```

</td>
<td valign="top">

```yaml
reload:
  watch: true
  debounce_secs: 60
```

</td>
</tr>
</tbody>
</table>

---

## `[timeout]`

Connection timeout controls. **Static** — applied once at startup; the connection pool and acceptor are built with these
values.

| Key                        | Type    | Default             | Description                                                                                                                           |
|----------------------------|---------|---------------------|---------------------------------------------------------------------------------------------------------------------------------------|
| `upstream_connect_ms`      | integer | absent (no timeout) | TCP connect timeout to backend in milliseconds. Absent or omitted = no timeout.                                                       |
| `proxy_idle_ms`            | integer | `20000`             | Inbound idle timeout in milliseconds. Applied as HTTP/1.1 `header_read_timeout` and HTTP/2 keep-alive interval.                       |
| `tls_handshake_secs`       | integer | `5`                 | Maximum seconds to complete the client TLS handshake. Slow/malicious clients that stall the handshake are disconnected.               |
| `connection_handling_secs` | integer | `300`               | Maximum total seconds for a full connection lifecycle (read request + proxy + write response). Guards against extremely slow clients. |
| `drain_delay_secs`         | integer | `0`                 | Seconds to fail `/ready` while still accepting connections (graceful drain phase 1). `0` = fail readiness and stop accepting together. Size so `drain_delay_secs + shutdown_secs` is less than the orchestrator stop grace (`terminationGracePeriodSeconds`, systemd `TimeoutStopSec`). |
| `shutdown_secs`            | integer | `30`                | After drain delay: seconds for in-flight requests to finish after the listen socket closes (phase 2).                                 |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[timeout]
upstream_connect_ms = 5000
proxy_idle_ms = 20000
tls_handshake_secs = 5
connection_handling_secs = 300
drain_delay_secs = 0
shutdown_secs = 30
```

</td>
<td valign="top">

```yaml
timeout:
  upstream_connect_ms: 5000
  proxy_idle_ms: 20000
  tls_handshake_secs: 5
  connection_handling_secs: 300
  drain_delay_secs: 0
  shutdown_secs: 30
```

</td>
</tr>
</tbody>
</table>

### `[timeout.keep_alive]`

HTTP/1.1 keep-alive plus upstream and client TCP keepalive. `enabled` controls HTTP/1.1 persistent connections and the HTTP/2 inbound PING keep-alive (`proxy_idle_ms`); HTTP/2 connections stay persistent either way. `false` also disables upstream and client TCP keepalive.

| Key                        | Type    | Default | Description                                                                                                                                                                                   |
|----------------------------|---------|---------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `enabled`                  | bool    | `true`  | Enable HTTP/1.1 persistent connections (`Connection: keep-alive`), HTTP/2 inbound PING keep-alive, and client/upstream TCP keepalive. `false` turns all three off.                            |
| `upstream_idle_timeout`    | integer | `20`    | Seconds a proxy → backend connection can be idle before TCP keepalive probes start. Detects dead backend connections. Aligned with rpxy's `upstream_idle_timeout`.                            |
| `client_tcp_idle_secs`     | integer | `20`    | Seconds a client → proxy connection can be idle before TCP keepalive probes start. Detects clients that vanished without closing.                                                             |
| `tcp_interval_secs`        | integer | `10`    | Seconds between TCP keepalive probes, on both client and upstream sockets.                                                                                                                    |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[timeout.keep_alive]
enabled = true
upstream_idle_timeout = 20
client_tcp_idle_secs = 20
tcp_interval_secs = 10
```

</td>
<td valign="top">

```yaml
timeout:
  keep_alive:
    enabled: true
    upstream_idle_timeout: 20
    client_tcp_idle_secs: 20
    tcp_interval_secs: 10
```

</td>
</tr>
</tbody>
</table>

---

## `[backend_pool]`

HTTP connection pool for proxy → backend connections. **Dynamic** (hot-reloadable). Changing this triggers pool
recreation and draining of old connections.

| Key                      | Type    | Default | Description                                                                                                            |
|--------------------------|---------|---------|------------------------------------------------------------------------------------------------------------------------|
| `enabled`                | bool    | `true`  | Enable connection pooling. Set to `false` to open a new connection for every request (not recommended for production). |
| `idle_timeout`           | integer | `90`    | Seconds before an idle pooled connection is closed and removed.                                                        |
| `pool_max_idle_per_host` | integer | `0`     | Maximum idle connections kept per backend host. `0` = unlimited.                                                       |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[backend_pool]
enabled = true
idle_timeout = 90
pool_max_idle_per_host = 0
```

</td>
<td valign="top">

```yaml
backend_pool:
  enabled: true
  idle_timeout: 90
  pool_max_idle_per_host: 0
```

</td>
</tr>
</tbody>
</table>

---

## `[security]`

### Top-level security keys

| Key               | Type         | Default | Description                                                                         |
|-------------------|--------------|---------|-------------------------------------------------------------------------------------|
| `max_connections` | integer      | `512`   | Maximum concurrent client connections. **Static** — enforced at the acceptor level. |
| `trusted_proxies` | table        | `{}`    | Trusted reverse-proxy configuration for real-client-IP resolution. **Global only** — a property of the network topology, *not* overridable per domain/route. **Dynamic** (hot-reloadable). See sub-keys below. |

#### `[security.trusted_proxies]`

| Key        | Type         | Default | Description                                                                          |
|------------|--------------|---------|--------------------------------------------------------------------------------------|
| `cidrs`    | string array | `[]`    | Trusted reverse-proxy CIDRs. When empty (default), the non-forgeable TCP peer IP is used. When set and the peer is a trusted proxy, `X-Forwarded-For` is walked right-to-left and the first IP **not** in this list is used; if a hop on the way cannot be parsed, the walk fails closed to the TCP peer IP. The same boundary decides the `X-Forwarded-For` sent to backends: from an untrusted peer the inbound header is discarded (peer IP only, and an inbound `Forwarded` header is removed); from a trusted proxy the chain is kept from the real client rightwards. Consumed by rate limiting (`limit_by = "ip" \| "combined"`), `X-Forwarded-For` forwarding and PROXY protocol. Accepts CIDR notation. |
| `insecure` | boolean      | `false` | Trust **every** peer, regardless of `cidrs` (Traefik-style). Dangerous: any client can then spoof `X-Forwarded-For` and the PROXY protocol header. Set to `true` to opt in deliberately (e.g. behind a controlled L4 LB); this also silences the trust-all config warning. |

> **Validation:** `trusted_proxies` is the trust boundary for `X-Forwarded-For` and the PROXY protocol
> header — a peer inside it may declare the real client address. On load, `--validate`, and every hot
> reload the proxy logs a non-fatal warning if a `cidrs` entry is **trust-all** (`0.0.0.0/0` or `::/0`;
> anyone can then spoof the client IP) or a **very broad public range** (IPv4 broader than `/8` or IPv6
> broader than `/7`). Standard private/reserved ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`,
> `fe80::/10`) never warn. Set `insecure = true` to silence the trust-all warning when it is intentional.
> These are warnings, not errors: loading still succeeds. With `huginn-proxy --validate --strict`, any
> config warning makes validation exit non-zero (useful in CI).

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[security]
max_connections = 512

# Trusted load balancers in front of the proxy; recover the real client IP from XFF.
[security.trusted_proxies]
cidrs = ["10.0.0.0/8", "172.16.0.0/12"]
```

</td>
<td valign="top">

```yaml
security:
  max_connections: 512
  # Trusted load balancers in front of the proxy; recover the real client IP from XFF.
  trusted_proxies:
    cidrs:
      - "10.0.0.0/8"
      - "172.16.0.0/12"
```

</td>
</tr>
</tbody>
</table>

### `[security.ip_filter]`

IP-based access control. **Dynamic** (hot-reloadable).

| Key         | Type             | Default      | Description                                                                                                |
|-------------|------------------|--------------|------------------------------------------------------------------------------------------------------------|
| `mode`      | string           | `"disabled"` | Filter mode: `"disabled"`, `"allowlist"` (only listed IPs pass), or `"denylist"` (listed IPs are blocked). |
| `allowlist` | array of strings | `[]`         | CIDR ranges allowed when `mode = "allowlist"`. Supports IPv4 and IPv6. Empty allowlist blocks all traffic. |
| `denylist`  | array of strings | `[]`         | CIDR ranges blocked when `mode = "denylist"`. Supports IPv4 and IPv6. Empty denylist allows all traffic.   |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
# Disabled (default)
[security.ip_filter]
mode = "disabled"

# Allowlist: only these IPs can connect
[security.ip_filter]
mode = "allowlist"
allowlist = ["10.0.0.0/8", "192.168.1.0/24", "::1/128"]

# Denylist: block these IPs
[security.ip_filter]
mode = "denylist"
denylist = ["192.168.1.100/32", "10.99.0.0/16"]
```

</td>
<td valign="top">

```yaml
# Disabled (default)
security:
  ip_filter:
    mode: "disabled"

# Allowlist: only these IPs can connect
security:
  ip_filter:
    mode: "allowlist"
    allowlist:
      - "10.0.0.0/8"
      - "192.168.1.0/24"
      - "::1/128"

# Denylist: block these IPs
security:
  ip_filter:
    mode: "denylist"
    denylist:
      - "192.168.1.100/32"
      - "10.99.0.0/16"
```

</td>
</tr>
</tbody>
</table>

### `[security.rate_limit]`

Global rate limiting. **Dynamic** (hot-reloadable). Per-domain override via
`[domains.security.rate_limit]` and per-route override via `[domains.routes.security.rate_limit]`,
each a **whole-block replace** (not a field-level merge).

The real client IP used for `limit_by = "ip" | "combined"` is resolved from the global
[`[security].trusted_proxies`](#top-level-security-keys).

| Key                   | Type    | Default | Description                                                                         |
|-----------------------|---------|---------|-------------------------------------------------------------------------------------|
| `enabled`             | bool    | `false` | Enable global rate limiting.                                                        |
| `requests_per_second` | integer | `1000`  | Sustained request rate allowed.                                                     |
| `burst`               | integer | `2000`  | Maximum burst size above the sustained rate.                                        |
| `window_seconds`      | integer | `1`     | Sliding window in seconds for the token bucket refill. Must be `> 0` when `enabled` — an enabled limiter with `window_seconds = 0` emits a non-fatal validation warning. |
| `limit_by`            | string       | `"ip"`  | Key used to track limits: `"ip"`, `"header"`, `"route"`, `"combined"` (IP + route). |
| `limit_by_header`     | string       | `null`  | Header name to use as the rate limit key when `limit_by = "header"`. Required in that mode — if missing, the limiter silently falls back to the client IP and a non-fatal validation warning is emitted. A request without the header, or with the header sent more than once, is also keyed by the client IP. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[security.rate_limit]
enabled = true
requests_per_second = 1000
burst = 2000
window_seconds = 1
limit_by = "ip"
```

</td>
<td valign="top">

```yaml
security:
  rate_limit:
    enabled: true
    requests_per_second: 1000
    burst: 2000
    window_seconds: 1
    limit_by: "ip"
```

</td>
</tr>
</tbody>
</table>

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
# Rate limit by API key header
[security.rate_limit]
enabled = true
requests_per_second = 200
burst = 400
limit_by = "header"
limit_by_header = "X-API-Key"
```

</td>
<td valign="top">

```yaml
# Rate limit by API key header
security:
  rate_limit:
    enabled: true
    requests_per_second: 200
    burst: 400
    limit_by: "header"
    limit_by_header: "X-API-Key"
```

</td>
</tr>
</tbody>
</table>

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
# Rate limit by real client IP behind a trusted load balancer.
# The client IP is resolved from the GLOBAL `[security].trusted_proxies`
# (walking XFF right-to-left); without it the TCP peer IP is used.
[security.trusted_proxies]
cidrs = ["10.0.0.0/8", "172.16.0.0/12"]

[security.rate_limit]
enabled = true
requests_per_second = 500
burst = 1000
limit_by = "ip"
```

</td>
<td valign="top">

```yaml
# Rate limit by real client IP behind a trusted load balancer.
# The client IP is resolved from the GLOBAL security.trusted_proxies
# (walking XFF right-to-left); without it the TCP peer IP is used.
security:
  trusted_proxies:
    cidrs:
      - "10.0.0.0/8"
      - "172.16.0.0/12"
  rate_limit:
    enabled: true
    requests_per_second: 500
    burst: 1000
    limit_by: "ip"
```

</td>
</tr>
</tbody>
</table>

### `[security.headers]`

Security headers added to every response. **Dynamic** (hot-reloadable).

| Key      | Type                     | Default | Description                               |
|----------|--------------------------|---------|-------------------------------------------|
| `custom` | array of `{name, value}` | `[]`    | Arbitrary headers added to all responses. |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[security.headers]
custom = [
    { name = "X-Frame-Options", value = "DENY" },
    { name = "X-Content-Type-Options", value = "nosniff" },
    { name = "Referrer-Policy", value = "strict-origin-when-cross-origin" },
]
```

</td>
<td valign="top">

```yaml
security:
  headers:
    custom:
      - name: "X-Frame-Options"
        value: "DENY"
      - name: "X-Content-Type-Options"
        value: "nosniff"
      - name: "Referrer-Policy"
        value: "strict-origin-when-cross-origin"
```

</td>
</tr>
</tbody>
</table>

#### `[security.headers.hsts]`

HTTP Strict Transport Security. Only meaningful when TLS is enabled.

| Key                  | Type    | Default    | Description                                                 |
|----------------------|---------|------------|-------------------------------------------------------------|
| `enabled`            | bool    | `false`    | Add `Strict-Transport-Security` header to responses.        |
| `max_age`            | integer | `31536000` | `max-age` in seconds (default = 1 year).                    |
| `include_subdomains` | bool    | `false`    | Add `includeSubDomains` directive.                          |
| `preload`            | bool    | `false`    | Add `preload` directive (for HSTS preload list submission). |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[security.headers.hsts]
enabled = true
max_age = 31536000
include_subdomains = true
preload = false
```

</td>
<td valign="top">

```yaml
security:
  headers:
    hsts:
      enabled: true
      max_age: 31536000
      include_subdomains: true
      preload: false
```

</td>
</tr>
</tbody>
</table>

#### `[security.headers.csp]`

Content Security Policy.

| Key       | Type   | Default                | Description                                        |
|-----------|--------|------------------------|----------------------------------------------------|
| `enabled` | bool   | `false`                | Add `Content-Security-Policy` header to responses. |
| `policy`  | string | `"default-src 'self'"` | Full CSP policy string.                            |

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
[security.headers.csp]
enabled = true
policy = "default-src 'self'; script-src 'self' 'unsafe-inline'"
```

</td>
<td valign="top">

```yaml
security:
  headers:
    csp:
      enabled: true
      policy: "default-src 'self'; script-src 'self' 'unsafe-inline'"
```

</td>
</tr>
</tbody>
</table>

---

## Complete minimal example

<table>
<thead>
<tr>
<th>TOML</th>
<th>YAML</th>
</tr>
</thead>
<tbody>
<tr>
<td valign="top">

```toml
preserve_host = false

[listen]
port = 8080

[[backends]]
address = "localhost:3000"

# A host-less domain is the catch-all: it matches any host (plain HTTP here).
# Routes live under the domain, never at the top level.
[[domains]]

[[domains.routes]]
prefix = "/"
backend = "localhost:3000"
```

</td>
<td valign="top">

```yaml
preserve_host: false

listen:
  port: 8080

backends:
  - address: "localhost:3000"

# A host-less domain is the catch-all: it matches any host (plain HTTP here).
# Routes live under the domain, never at the top level.
domains:
  - routes:
      - prefix: "/"
        backend: "localhost:3000"
```

</td>
</tr>
</tbody>
</table>

## Complete production example

See [`examples/config/compose.toml`](examples/config/compose.toml) and [`examples/config/compose.yaml`](examples/config/compose.yaml).
