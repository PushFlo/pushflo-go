# Security Policy

## Supported versions

Only the latest tagged release receives security fixes. The module targets the
two most recent Go releases.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Instead, use
GitHub's private vulnerability reporting on this repository
(*Security → Report a vulnerability*). You should receive a response within
7 days.

Please include a proof of concept or reproduction steps where possible.

## Scope notes

- The `envelope` package provides end-to-end confidentiality, authenticity,
  and replay protection for payloads carried over an untrusted relay. It does
  **not** hide metadata (message sizes, timing, active channels).
- The wire protocol is confirmed against the official `@pushflodev/sdk`
  v1.1.0 source and verified against the live service by the integration
  tests. The server authenticates WebSocket upgrades via a `?token=` query
  parameter — URLs can land in proxy/server logs, so treat any logged `pub_`
  key as revocable and rotate on suspicion of a leak.
- `MemoryReplayCache` is strictly memory-bounded (oldest ids evicted at the
  cap). Under a sustained flood of unique, validly signed messages the
  effective replay window shrinks below the TTL; size the limit for your
  peak rate x TTL or back the `ReplayCache` interface with a shared store.
- `examples/` are reference programs, not hardened production code. In
  particular, `examples/executor` executes HTTP requests received over its
  control channel by design; the envelope layer authenticates jobs, and
  egress to loopback/private/link-local addresses is blocked by default
  (`EXECUTOR_ALLOW_PRIVATE=1` opts out). Still deploy it with network egress
  restricted appropriately.

## Key handling

Private keys (`RECIPIENT_PRIVATE`, `SIGNER_PRIVATE`, `EXECUTOR_SIGN_PRIVATE`)
and API keys (`sec_`, `mgmt_`) must never be committed to source control.
Provide them via environment variables or a secret manager.
