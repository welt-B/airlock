# OrderGate Architecture

OrderGate is a lightweight Go gateway service that sits in front of order-processing APIs and outbound webhook delivery pipelines. It isolates cross-cutting edge concerns into five standard-library packages under `pkg/`.

## Package Overview

1. **`pkg/cache`** (`pkg/cache/ttl.go`): In-memory TTL cache storing hot order lookups and idempotency records. Protected by `sync.RWMutex`, with an injectable clock (`NewWithClock`) for deterministic unit tests and basic hit/miss/entry counters via `Stats()`.
2. **`pkg/webhook`** (`pkg/webhook/verify.go`): HMAC-SHA256 payload signing and verification for inbound partner callbacks. Uses `crypto/hmac.Equal` for constant-time digest comparison to avoid timing side channels.
3. **`pkg/pagination`** (`pkg/pagination/cursor.go`): Stateless cursor serialization (`Cursor{Offset}`) and page slicing (`Paginate`) for list endpoints so clients can page deterministically across sorted slices.
4. **`pkg/ratelimit`** (`pkg/ratelimit/limiter.go`): Thread-safe token bucket rate limiter configured in requests per minute (`ratePerMinute`) and maximum burst (`burst`). Supports deterministic timestamp evaluation via `AllowAt(now)`.
5. **`pkg/worker`** (`pkg/worker/pool.go`): Bounded goroutine worker pool (`Start(ctx, jobs)`) with a buffered result channel so asynchronous webhook fan-out and cache warmup jobs stay capped in concurrency.

## Request Lifecycle

An inbound request flows through four stages:

1. **Authenticate** — Webhook callbacks pass through `webhook.VerifyHeader` using the tenant's HMAC secret before JSON parsing.
2. **Throttle** — Per-tenant or per-route limits are enforced with `ratelimit.Limiter.Allow()`. Expensive batch endpoints typically use low-RPM policies (for example `10`–`30` RPM).
3. **Serve or Page** — Read endpoints check `cache.Cache.Get` first and fall back to database queries sliced via `pagination.Paginate`.
4. **Fan Out** — Background notifications and retry jobs are dispatched onto `worker.Pool.Start(ctx, jobs)` and drained until completion or context cancellation.

## Concurrency & Error Conventions

- All exported stateful types (`Cache`, `Limiter`) must be safe for concurrent goroutine access from HTTP handlers and background workers, including read-only inspection methods such as `Stats()`.
- Sentinel errors (`ErrMissingSignature`, `ErrInvalidSignature`, `ErrInvalidCursor`) allow callers to map failures cleanly to HTTP `400`/`401` status codes without string matching.
- Worker goroutines started with a `context.Context` must exit promptly once `ctx.Done()` closes, even if the caller stops consuming the result channel early.
