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
- The WebSocket/REST wire protocol in `protocol.go` / `publisher.go` is
  reconstructed from the public PushFlo SDK's behavior and must be confirmed
  against the real server before production use (see README).
- `examples/` are reference programs, not hardened production code. In
  particular, `examples/executor` executes HTTP requests received over its
  control channel by design; deploy it only with the envelope layer enabled
  and network egress restricted appropriately.

## Key handling

Private keys (`RECIPIENT_PRIVATE`, `SIGNER_PRIVATE`, `EXECUTOR_SIGN_PRIVATE`)
and API keys (`sec_`, `mgmt_`) must never be committed to source control.
Provide them via environment variables or a secret manager.
