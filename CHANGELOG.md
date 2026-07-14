# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-07-14

### Added

- Subscriber `Client` (WebSocket, auto-reconnect with jittered backoff,
  heartbeat, per-channel subscriptions) mirroring the TypeScript SDK.
- `Publisher` with retrying REST publish (`Publish`, `PublishRaw`,
  `PublishSealed`).
- `envelope` package: end-to-end encryption (X25519 NaCl sealed box) and
  authentication (Ed25519 signature over all metadata + ciphertext), with
  clock-skew and replay protection (`ReplayCache`, `MemoryReplayCache`) and
  key-rotation support via key IDs.
- Channel slug validation helpers (`IsValidChannelSlug`, `ToChannelSlug`,
  `ValidateChannelSlug`).
- Typed errors (`ConnectionError`, `AuthenticationError`, `NetworkError`,
  `ValidationError`).
- `Management` stub delineating the privileged (`mgmt_` key) API surface.
- Reference programs: `examples/subscribe`, `examples/keygen`,
  `examples/executor`.

### Known limitations

- The WebSocket frames and REST publish endpoint are inferred from the public
  SDK's documented behavior and must be confirmed against the PushFlo server
  (isolated in `protocol.go` / `publisher.go`).
- The `Management` API returns `ErrNotImplemented`.
