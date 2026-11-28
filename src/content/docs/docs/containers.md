---
title: "Containers and Docker Compose"
description: "Two Docker Compose layouts: full eBPF TCP SYN + TLS + HTTP fingerprints, or TLS + HTTP only."
sidebar:
  order: 30
---

Huginn Proxy is published as **container images**; how you compose them matters. There are **two different setups**:

1. **Full fingerprint path**: **TCP SYN** (eBPF sidecar) plus **TLS (JA4)** and **HTTP/2 (Akamai)** inside the proxy. Extra containers, kernel, and privileges.
2. **TLS + HTTP only**: **JA4** and **Akamai** still come from the proxy; the **TCP SYN** path (`x-tcp-p0f`) is **not** available without the eBPF stack.

Do not mix them blindly: the Compose files, images, and mounts are **not** drop-in replacements for each other.

Image names and tags: [Artifacts](/huginn-proxy/docs/artifacts/). Config samples live under [`examples/config/`](https://github.com/biandratti/huginn-proxy/tree/master/examples/config) (`compose.toml` / `compose.yaml`).

## TLS certificates on the host

The Compose examples mount **`./certs`** from `examples/` into the proxy at **`/config/certs`** (read-only). Paths and filenames must match what your config references (the samples expect PEM material such as **`server.crt`** and **`server.key`** under that mount).

For local runs, **`./examples/setup/certs`** creates `examples/certs/` with `mkcert` (trusted `https://localhost`) and sets the key permissions for you. It does not start any container. `./examples/setup/up` calls it as part of the release stack. See [Quick start](/huginn-proxy/docs/quick-example/) and [`examples/README.md`](https://github.com/biandratti/huginn-proxy/blob/master/examples/README.md).

In production, use real certificates ([TLS](/huginn-proxy/docs/tls/)). The official images run as UID **10001**, so the mounted files must be readable by that user.

---

## Full stack: TCP SYN + TLS + HTTP fingerprints

**What you get**

| Layer | Where it runs | Notes |
| --- | --- | --- |
| **TLS JA4** | Proxy process | From the client→proxy TLS handshake. |
| **HTTP/2 Akamai** | Proxy process | On HTTP/2 connections. |
| **TCP SYN (p0f-style)** | **eBPF agent** container + XDP/TC | Requires Linux (e.g. kernel ≥ 5.11), `bpffs`, pinned maps, and caps. See [eBPF TCP setup](/huginn-proxy/docs/ebpf-setup/). |

**Compose layout**

- **`proxy`:** image `ghcr.io/biandratti/huginn-proxy:latest` (full binary, not the `plain` variant).
- **`ebpf-agent`:** image `ghcr.io/biandratti/huginn-proxy-ebpf-agent:latest`, `network_mode: "service:proxy"` so the capture program (XDP or TC) attaches next to the proxy listener.
- **`bpffs`** volume mounted in **both** agent and proxy; **`HUGINN_EBPF_PIN_PATH`** must match (e.g. `/sys/fs/bpf/huginn`).
- **Backends** in the example are sample upstreams (e.g. `traefik/whoami`).

**Reference files:** build from source → [`examples/docker-compose.ebpf.yml`](https://github.com/biandratti/huginn-proxy/blob/master/examples/docker-compose.ebpf.yml) · pre-built GHCR images → [`examples/docker-compose.release-ebpf.yml`](https://github.com/biandratti/huginn-proxy/blob/master/examples/docker-compose.release-ebpf.yml)

**Proxy `command` and `environment`:** the first CLI argument is the config path: **`compose.toml`** or **`compose.yaml`** (or any name); TOML vs YAML follows the **file extension**. Typical **`environment`** entries: **`HUGINN_EBPF_PIN_PATH`** (must match the agent), optional **`HUGINN_EBPF_RECONNECT_POLL_SECS`**. Config / PEM hot reload is controlled by **`[reload]`** in the config file (watch defaults to on). Map capacity, capture backend, and the optional SYN rate limiter (`HUGINN_EBPF_SYN_MAP_MAX_ENTRIES`, `HUGINN_EBPF_CAPTURE`, `HUGINN_EBPF_RATE_LIMIT_*`) are set on the **agent**. See [Configuration overview](/huginn-proxy/docs/configuration/#environment-variables) and [eBPF TCP setup](/huginn-proxy/docs/ebpf-setup/#environment-variables). Ensure **`fingerprint.tcp_enabled`** matches this stack.

From the repository root:

```bash
# Pre-built GHCR images: certs, pull, start, health check
./examples/setup/up --ebpf

# Or build from source (create the certs first)
./examples/setup/certs
docker compose -f examples/docker-compose.ebpf.yml up --build
```

On macOS, build from source with `-f examples/setup/ipv4-ebpf.yml` added. Stop the release stack with `./examples/setup/down`. Details: [Quick start](/huginn-proxy/docs/quick-example/).

Pin **`:latest`** to **`:vX.Y.Z`** on **all** `huginn-proxy*` images from the same release.

---

## TLS + HTTP fingerprints only (no TCP SYN)

**What you get**

- **TLS JA4** and **HTTP/2 Akamai**: same as in the full stack, as long as `[fingerprint]` and routes allow it.
- **No TCP SYN header**: no eBPF agent, no XDP/TC capture, no `bpffs` for this path.

**Compose layout**

- **Single `proxy` service** (plus backends in the example). **No** `ebpf-agent` service.
- **Pre-built GHCR images:** image `ghcr.io/biandratti/huginn-proxy-plain:latest` (no local Docker build required).

**Reference files:** build from source → [`examples/docker-compose.without-ebpf.yml`](https://github.com/biandratti/huginn-proxy/blob/master/examples/docker-compose.without-ebpf.yml) · pre-built GHCR images → [`examples/docker-compose.release-without-ebpf.yml`](https://github.com/biandratti/huginn-proxy/blob/master/examples/docker-compose.release-without-ebpf.yml)

It mounts config and certs like the eBPF release file. Pass the config via **`command`** (first arg) and/or **`HUGINN_CONFIG_PATH`**; **`.yaml` / `.yml` vs `.toml`** is determined by the path extension. Hot reload: **`[reload]`** in the config file ([Configuration overview](/huginn-proxy/docs/configuration/)). No **`HUGINN_EBPF_*`** vars on the plain image unless you mistakenly mix layouts.

From the repository root:

```bash
# Pre-built GHCR images: certs, pull, start, health check
./examples/setup/up

# Or build from source (create the certs first)
./examples/setup/certs
docker compose -f examples/docker-compose.without-ebpf.yml up --build
```

On macOS, build from source with `-f examples/setup/ipv4.yml` added. Stop the release stack with `./examples/setup/down`. Details: [Quick start](/huginn-proxy/docs/quick-example/).

---

## Production checklist (short)

- TLS rotation and watch delay when using file-based certs.
- Resource limits and `security.max_connections`.
- With eBPF: scrape **proxy** metrics (e.g. `:9090`) and **agent** metrics (e.g. `:9091`) as in the Compose files.

For Kubernetes, see [Kubernetes](/huginn-proxy/docs/kubernetes/).
