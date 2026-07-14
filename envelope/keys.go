// Package envelope adds an end-to-end encryption layer on top of any transport
// (PushFlo channels, HTTP, a message queue, ...). It seals a payload to a
// recipient's X25519 public key using a NaCl sealed box, then signs the sealed
// blob with the sender's Ed25519 key so the recipient can prove who produced
// it. The transport (e.g. the PushFlo relay) only ever sees opaque ciphertext.
//
// Threat model: the relay is untrusted. It can drop, delay, duplicate, or
// reorder messages, but it cannot read payloads (sealed box) nor forge or
// tamper with them (Ed25519 signature), and replays are rejected (message id +
// timestamp). It can still observe metadata: message sizes, timing, and which
// channels are active.
package envelope

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/nacl/box"
)

// RecipientKeyPair is the X25519 key pair a recipient (e.g. an executor/agent)
// uses to receive sealed payloads. The public half is registered with the
// sender at enrollment; the private half never leaves the recipient.
type RecipientKeyPair struct {
	Public  [32]byte
	Private [32]byte
}

// SigningKeyPair is the Ed25519 key pair the sender (e.g. the cloud manager)
// uses to authenticate payloads. The public half is distributed to recipients.
type SigningKeyPair struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

// GenerateRecipientKeyPair creates a fresh X25519 key pair.
func GenerateRecipientKeyPair() (*RecipientKeyPair, error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &RecipientKeyPair{Public: *pub, Private: *priv}, nil
}

// GenerateSigningKeyPair creates a fresh Ed25519 key pair.
func GenerateSigningKeyPair() (*SigningKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &SigningKeyPair{Public: pub, Private: priv}, nil
}

// --- base64 encoding helpers (for enrollment / config storage) --------------

var b64 = base64.StdEncoding

// EncodePublicKey encodes an X25519 public key as base64.
func EncodePublicKey(k [32]byte) string { return b64.EncodeToString(k[:]) }

// EncodePrivateKey encodes an X25519 private key as base64. Store securely.
func EncodePrivateKey(k [32]byte) string { return b64.EncodeToString(k[:]) }

// DecodeKey32 decodes a base64 string into a 32-byte key.
func DecodeKey32(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := b64.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("envelope: invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("envelope: expected 32-byte key, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// EncodeSigningPublic encodes an Ed25519 public key as base64.
func EncodeSigningPublic(k ed25519.PublicKey) string { return b64.EncodeToString(k) }

// EncodeSigningPrivate encodes an Ed25519 private key as base64. Store securely.
func EncodeSigningPrivate(k ed25519.PrivateKey) string { return b64.EncodeToString(k) }

// DecodeSigningPublic decodes a base64 Ed25519 public key.
func DecodeSigningPublic(s string) (ed25519.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("envelope: invalid base64 signing key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("envelope: expected %d-byte ed25519 public key, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// DecodeSigningPrivate decodes a base64 Ed25519 private key.
func DecodeSigningPrivate(s string) (ed25519.PrivateKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("envelope: invalid base64 signing key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("envelope: expected %d-byte ed25519 private key, got %d", ed25519.PrivateKeySize, len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

// randomID returns a 128-bit random identifier as base64url (used for message
// IDs when the caller does not supply one).
func randomID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// errEmptyKey is returned when a required key is missing.
var errEmptyKey = errors.New("envelope: key is empty")
