# Phase 1: Privileged HTTP and Peer Boundary Review

Date: 2026-12-17  
Review base: `main` at `898fcce04b9fdf165f916ad656180b1447de2ab5`

## Scope

Reviewed the HTTP request dispatcher and GET/POST route mixins, operator bearer-token checks, public transaction rate limiter, request-size/concurrency/time bounds, peer URL policy, peer frame authentication, peer session and nonce handling, block range storage, and their security regression tests.

This is a code review and regression-test change. It is not an external security assessment.

## Findings and disposition

### HTTP authentication and data exposure

- **Confirmed, fixed (P1):** `GET /operations/*` was not covered by the POST-wide operator-authentication guard. These routes include endpoints that sign audit, release, project-bundle, and consensus-upgrade artifacts. Some reports also disclose local database paths and hashes, custody/provider state, or runtime configuration. The common GET dispatcher now authorizes the entire `/operations/` prefix before service methods run.
- **Confirmed, fixed (P1):** `GET /wallets/status` exposed wallet labels, addresses, provider/custody metadata, reservation state, and recovery status without operator authentication. It is now protected.
- **Confirmed, fixed (P1):** `GET /status` returned the full operational report without authorization, including wallet-custody status, peer/session counts, provider policy, and migration state. It is now protected. `GET /health` remains public and returns only the status field.
- **Confirmed, fixed (P2):** `GET /crypto/performance` executes live provider signing and verification probes without operator authentication. It is now protected.
- **Confirmed, fixed (P1):** `GET /migration/economics-governance` creates an identity-signed manifest and was publicly callable. It is now protected. The separate `GET /migration/claims/receipt` remains operator-authenticated whenever signing is requested; unsigned receipts remain readable.

The POST dispatcher already authenticates every non-peer route other than public `POST /transactions` before reading or decoding the body. Peer POST paths carry signed, chain-bound envelopes and enforce admitted identity/session policy, request method/path/payload binding, nonce uniqueness, timestamp skew, and bounded frame/body sizes.

### Block-query resource bounds

- **Confirmed, fixed (P1):** Authenticated `POST /peer/blocks` loaded every canonical block from the requested height and only then sliced the result to `max_peer_blocks_per_request`. A valid peer could therefore force memory and database work proportional to chain length on every bounded-looking request.
- **Confirmed, fixed (P2):** Public `GET /blocks` returned the full remaining canonical chain in one response and did not validate malformed or out-of-range heights consistently.

SQLite block range reads now accept and validate an optional positive limit and apply it in SQL. Peer block reads pass the configured maximum to storage. Public block reads return a bounded page (defaulting to that maximum, and never exceeding it), with `next_start_height` and `page_limit` pagination metadata. Invalid heights, limits, and malformed block paths return HTTP 400.

### Authentication parser robustness

- **Confirmed, fixed (P2):** A non-ASCII bearer value could raise `TypeError` in `hmac.compare_digest(str, str)`, because the string form only accepts ASCII. Authentication now compares UTF-8 byte strings, so malformed Unicode credentials fail as an ordinary 401 response.

## Rate limits and transport controls observed

- Public transaction submission uses a fixed-window per-source limit. Production-like deployments require the configured shared Redis limiter and fail closed if it is absent or unavailable. Development/test uses a bounded process-local window map.
- HTTP request bodies have a configurable byte cap; request handlers have socket timeouts; concurrent handlers are capped.
- Redis TLS uses certificate and hostname verification with TLS 1.2 or newer.
- Peer frames have a bounded body size, bounded nonce size and retention/capacity policy; peer block response count is capped in storage after this change. Session expiry and replay protection are enforced.

## Residual risks to track

- **P2, architectural concern:** Authenticated operator endpoints do not have a dedicated failed-token or per-route request-rate limiter. Exposed deployments rely on the handler concurrency/socket bounds, TLS, and the secrecy of the bearer token. Consider a shared limiter for failed operator authentication before production exposure.
- **P2, architectural concern:** Public read-only endpoints and admitted peer operations do not have general per-source/per-identity request-rate limits. Current controls bound concurrent handlers, request sizes, peer sessions/nonces, and block pages, but do not provide a sustained request quota. Add workload-based per-source and per-peer limits if deployment threat modeling requires them; avoid using a process-local counter as a production distributed limit.
- Public chain data endpoints are intentionally unauthenticated; access controls at the reverse proxy/firewall remain an operator deployment responsibility.

## Regression coverage and acceptance

Added tests assert sensitive GET routes reject unauthenticated requests before accessing service state, health responses omit operational details, malformed bearer strings fail safely, public block pages are capped with pagination metadata, malformed block heights return 400, and SQLite applies range limits. The existing test suites continue to cover public transaction rate limiting, POST authentication-before-body-read, peer frame/session/nonce/replay controls, and transport limits.

Acceptance requires all focused security tests and the complete configured GitHub Actions matrix to pass on the final PR head.
