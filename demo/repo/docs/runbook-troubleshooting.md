# OrderGate Troubleshooting Runbook

Operational playbook for diagnosing common incidents and answering recurring support questions.

## 1. Cache / Redis Pool Connection Timeouts & Evictions (Ref: `#101`)

**Symptoms:** Sudden spike in p99 read latency, `context deadline exceeded` errors from Redis pool acquisition, or elevated eviction counts after traffic bursts.

**Checks:**
1. Verify `REDIS_POOL_SIZE` is at least `2x` peak concurrent request handlers (baseline default: `32`; high-traffic clusters use `64`–`128`).
2. Inspect eviction rate alongside `CACHE_DEFAULT_TTL`; overly long TTLs combined with unbounded high-cardinality keys exhaust memory and cause churn.
3. For local in-memory cache regressions, confirm `ttl == 0` entries are not expiring prematurely and check `go test -race ./pkg/cache/...` if the process crashes with `concurrent map read and map write`.

## 2. Webhook Signature Mismatch Behind Reverse Proxy (Ref: `#102`)

**Symptoms:** Webhook deliveries succeed when sent directly to OrderGate, yet fail with `401` (`missing X-Hub-Signature-256 header` or `invalid HMAC-SHA256 signature`) after passing through nginx, Envoy, or HTTP/2 ingress.

**Root Cause & Remediation:**
- Reverse proxies frequently lowercase header names (`x-hub-signature-256`), breaking case-sensitive map lookups.
- GitHub and standard senders prefix digests with `sha256=`, which must be stripped before calling `hex.DecodeString`.
- Confirm raw request bytes (unmodified whitespace/key ordering) are passed into `VerifyHeader`.

## 3. Pagination Cursor Decoding Failures (`-` / `_` Tokens) (Ref: `#103`)

**Symptoms:** Clients receive `pagination: invalid cursor: illegal base64 data` when sending back tokens rewritten by API gateways or URL query parsers.

**Remediation:**
- Use `base64.RawURLEncoding` (URL-safe alphabet `-` and `_`, no `=` padding) on both encode and decode paths.
- Ensure HTTP handlers and `Paginate` clamp or reject `limit <= 0` so malformed query strings (`?limit=-5`) cannot panic slice indexing.

## 4. Low-RPM Rate Limiter Denying All Traffic After Burst (Ref: `#104`)

**Symptoms:** Endpoints configured with `RATELIMIT_RPM < 60` (e.g. `10` or `30` RPM) serve the initial burst and then return `429 Too Many Requests` indefinitely, even minutes later.

**Root Cause:**
- Integer division (`ratePerMinute / 60`) truncates values below `60` to `0`, setting `refillPerSec = 0`.
- Cast to floating point before division (`float64(ratePerMinute) / 60.0`) and verify with `AllowAt` tests covering `30` RPM and `12` RPM.

## 5. Worker Pool Graceful Drain & Goroutine Leaks (Ref: `#105`)

**Symptoms:** Pods hang during rolling deploys until Kubernetes sends `SIGKILL`, or goroutine count climbs monotonically when callers cancel requests early.

**Configuration & Triage:**
1. Set `WORKER_SHUTDOWN_TIMEOUT` (default `15s`) slightly above your p99 handler duration, and keep pod `terminationGracePeriodSeconds` at least `5s` higher than `WORKER_SHUTDOWN_TIMEOUT`.
2. Stop accepting new jobs on `SIGTERM`, wait for in-flight jobs up to the shutdown timeout, then cancel `ctx`.
3. Capture `GET /debug/pprof/goroutine?debug=2` if goroutines persist after `ctx` cancellation; check for unguarded sends (`resCh <- res`) blocking on a full results channel instead of selecting on `<-ctx.Done()`.

## 6. Clock Skew & TTL Expiration FAQ (Ref: `#106`)

**Question:** Why do cached entries appear to expire a few seconds early or late across multiple nodes?

**Checks:**
- Verify NTP/chrony synchronization (`chronyc tracking` or `timedatectl status`) on every node. Drift above `250ms` shifts wall-clock expiration across cache shards.
- Remember that Go's `time.Now()` carries a monotonic reading for in-process duration comparisons (`now.Before(expiresAt)`), whereas persisted timestamps serialized across machines rely solely on wall-clock UTC time.
- For keys that must never expire, set `ttl == 0` (per `docs/configuration.md`) instead of relying on arbitrary far-future durations.

## 7. Information Required for Vague Bug Reports

When a report lacks actionable detail, request:
1. OrderGate version / commit SHA and Go version (`go version`).
2. Relevant configuration values (`CACHE_DEFAULT_TTL`, `RATELIMIT_RPM`, `PAGINATION_DEFAULT_LIMIT`, `WORKER_SHUTDOWN_TIMEOUT`).
3. Minimal reproduction steps or failing request/header example (with secrets redacted).
4. Exact error message, HTTP status code, or stack trace / `-race` output.
