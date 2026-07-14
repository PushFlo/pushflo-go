// Package pushflo is a Go client SDK for the PushFlo real-time messaging
// service (https://pushflo.dev), mirroring the ergonomics of the official
// TypeScript SDK.
//
// It provides:
//
//   - Client: a WebSocket subscriber with auto-reconnect, heartbeat, and
//     per-channel subscriptions (publish keys, "pub_...").
//   - Publisher: REST publishing with retry and jittered backoff (secret
//     keys, "sec_..."), including PublishSealed for end-to-end encrypted
//     payloads.
//   - Management: the privileged API surface (management keys, "mgmt_..."),
//     kept separate from the publish path.
//
// The subpackage envelope adds a transport-agnostic end-to-end encryption
// layer (X25519 sealed box + Ed25519 signature) so the relay only ever
// carries ciphertext it cannot read, forge, or replay.
//
// The WebSocket wire frames and REST endpoint are reconstructed from the
// public SDK's behavior and are isolated in protocol.go and publisher.go;
// confirm them against the PushFlo server before production use.
package pushflo
