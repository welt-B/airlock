# OrderGate Configuration Guide

All OrderGate components are configured via environment variables or constructor arguments. This document defines the expected runtime contract for each subsystem.

## Cache (`pkg/cache`)

| Setting | Default | Contract |
| --- | --- | --- |
| `CACHE_DEFAULT_TTL` | `5m` | Positive Go duration (e.g. `30s`, `5m`). **`<= 0` means no expiry**: entries stored with `ttl <= 0` (zero or negative duration) must remain cached indefinitely until explicitly deleted via `Delete` or evicted on restart. |
| `CACHE_MAX_ENTRIES` | `10000` | Soft capacity guideline for sizing hot key caches and monitoring `Stats().Entries`. |
| `REDIS_POOL_SIZE` | `32` | Upstream Redis pool size when running behind the distributed cache adapter. See incident `#101` in the runbook before lowering this value. |

> **Note:** `Stats()` is scraped periodically by the metrics goroutine concurrently with `Set`/`Get`/`Delete` traffic and must synchronize access to the internal map.

## Webhook Verification (`pkg/webhook`)

| Setting | Default | Contract |
| --- | --- | --- |
| `WEBHOOK_SECRET` | _(required)_ | Shared HMAC-SHA256 signing secret. Rotate quarterly. |
| `WEBHOOK_SIGNATURE_HEADER` | `X-Hub-Signature-256` | HTTP proxies (nginx, Envoy, Cloudflare, HTTP/2 gateways) commonly normalize header names to lowercase (`x-hub-signature-256`). Callers passing header maps must match case-insensitively. |

Accepted signature header format:
- Standard GitHub/partner format: `sha256=<64-char lowercase hex digest>`
- Legacy internal format: `<64-char lowercase hex digest>`

Verification must strip an optional leading `sha256=` prefix (case-insensitive) before hex-decoding and running constant-time HMAC comparison.

## Pagination (`pkg/pagination`)

| Setting | Default | Contract |
| --- | --- | --- |
| `PAGINATION_DEFAULT_LIMIT` | `25` | Page size applied when a client omits `limit` or passes `limit <= 0`. Invalid non-positive limits must never panic. |
| `PAGINATION_MAX_LIMIT` | `100` | Upper bound enforced at the HTTP handler layer. |

Cursor encoding format:
- Cursors are opaque URL-safe base64 tokens **without padding** (`base64.RawURLEncoding`) so gateways and query-string encoders do not corrupt `+`, `/`, or `=` characters.

## Rate Limiter (`pkg/ratelimit`)

| Setting | Default | Contract |
| --- | --- | --- |
| `RATELIMIT_RPM` | `120` | Steady-state requests per minute. Supports fractional per-second refill rates, including low-RPM policies below `60` RPM (e.g. `10` RPM = `0.1667` tokens/sec, `30` RPM = `0.5` tokens/sec). |
| `RATELIMIT_BURST` | `20` | Maximum token bucket capacity (minimum `1`). |

## Worker Pool (`pkg/worker`)

| Setting | Default | Contract |
| --- | --- | --- |
| `WORKER_POOL_SIZE` | `8` | Fixed count of worker goroutines spawned per pool. |
| `WORKER_QUEUE_SIZE` | `64` | Buffered result channel capacity. |
| `WORKER_SHUTDOWN_TIMEOUT` | `15s` | Graceful drain window after `SIGTERM`/`SIGINT` before cancelling the root `context.Context`. Workers must stop blocking on channel sends once `ctx.Done()` fires. |
