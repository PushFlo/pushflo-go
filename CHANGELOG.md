# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-07-14

### Fixed

- **Wire protocol corrected against the official `@pushflodev/sdk` v1.1.0
  source and verified against the live service** (integration test suite):
  - WebSocket auth uses the `?token=` query parameter (was `?key=`).
  - Inbound message frames carry `messageId` and `data` (were read as `id`
    and `content`), and error frames carry `error` (was read as `message`).
  - REST publish responses are unwrapped from the `{"success":true,"data":…}`
    envelope; previously the result always decoded empty.
- The client now counts as connected only after the server's `connected`
  frame (parity with the official SDK); `Connect` fails fast on in-band
  `UNAUTHORIZED`/`INVALID_TOKEN` error frames.
- Dead connections are detected via read deadlines sized to the heartbeat
  (2x interval + slack) instead of lingering until OS-level timeouts.
- `MemoryReplayCache` is now strictly bounded: oldest entries are evicted at
  the cap (was unbounded growth under a flood of unique valid messages).
  `NewMemoryReplayCacheWithLimit` configures the cap.

### Added

- `Message.ClientID` (sender's client id) and full `PublishResult`
  (`ChannelSlug`, `EventType`, `ClientID`, `CreatedAt`).
- Publish API error bodies (`{"error","code"}`) surfaced in error messages;
  `eventType` defaults to `"message"` (server-side default).
- Integration tests against the live service, skipped unless
  `PUSHFLO_PUBLISH_KEY`/`PUSHFLO_SECRET_KEY` are set.
- WebSocket protocol unit tests (handshake, dispatch, auth-error, timeout).
- `examples/executor`: egress guard blocking loopback/private/link-local
  destinations by default (post-DNS check; `EXECUTOR_ALLOW_PRIVATE=1` opts
  out).

### Changed

- `Management` now defaults to the Console API base URL
  (`console.pushflo.dev`), where channel/project CRUD actually lives.
- Auto-reconnect only engages for connections that were fully established;
  a failed initial handshake surfaces synchronously.

### Removed

- `authViaQueryParam` toggle and the speculative auth-frame path (the real
  auth mechanism is confirmed).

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
