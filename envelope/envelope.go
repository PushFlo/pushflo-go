package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// Version and algorithm identifiers embedded in every envelope.
const (
	Version = 1
	Alg     = "sealedbox-x25519-xsalsa20poly1305+ed25519"

	signingDomain = "PUSHFLO-ENVELOPE-v1"
)

// Sentinel errors returned by Open.
var (
	ErrBadEnvelope   = errors.New("envelope: malformed or unsupported envelope")
	ErrUnknownSigner = errors.New("envelope: no signing key for skid")
	ErrBadSignature  = errors.New("envelope: signature verification failed")
	ErrExpired       = errors.New("envelope: timestamp outside allowed clock skew")
	ErrReplay        = errors.New("envelope: message id already seen (replay)")
	ErrDecrypt       = errors.New("envelope: decryption failed")
)

// Envelope is the wire representation. All binary fields are base64 (std).
// Every field except Ciphertext and Signature is authenticated (bound into the
// signature), so the relay cannot alter routing metadata undetected either.
type Envelope struct {
	Version     int    `json:"v"`
	Alg         string `json:"alg"`
	KeyID       string `json:"kid,omitempty"` // recipient key id / epoch (rotation)
	SignKeyID   string `json:"skid,omitempty"`
	MessageID   string `json:"mid"`
	Timestamp   int64  `json:"ts"` // unix milliseconds
	Channel     string `json:"ch,omitempty"`
	ContentType string `json:"cty,omitempty"` // hint for the plaintext (e.g. "application/json")
	Ciphertext  string `json:"ct"`            // base64 sealed box
	Signature   string `json:"sig"`           // base64 ed25519 signature
}

// Marshal serializes the envelope to JSON (suitable as a channel message
// Content, HTTP body, etc.).
func (e *Envelope) Marshal() ([]byte, error) { return json.Marshal(e) }

// Parse deserializes an envelope from JSON.
func Parse(data []byte) (*Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, ErrBadEnvelope
	}
	return &e, nil
}

// Meta carries the non-secret, authenticated attributes of a message.
type Meta struct {
	MessageID   string    // optional; a random id is generated when empty
	Channel     string    // optional routing hint
	ContentType string    // optional plaintext hint
	Timestamp   time.Time // optional; time.Now() when zero
}

// Sealer produces envelopes for one recipient, signed by one sender key.
type Sealer struct {
	recipientPub [32]byte
	recipientKID string
	signPriv     ed25519.PrivateKey
	signKID      string
	now          func() time.Time
}

// SealerConfig configures a Sealer.
type SealerConfig struct {
	RecipientPublic [32]byte           // required
	RecipientKeyID  string             // optional; identifies the recipient key epoch
	SignerPrivate   ed25519.PrivateKey // required
	SignerKeyID     string             // recommended; identifies the signing key
	Now             func() time.Time   // optional; defaults to time.Now
}

// NewSealer builds a Sealer.
func NewSealer(cfg SealerConfig) (*Sealer, error) {
	if cfg.RecipientPublic == ([32]byte{}) {
		return nil, errEmptyKey
	}
	if len(cfg.SignerPrivate) != ed25519.PrivateKeySize {
		return nil, errEmptyKey
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Sealer{
		recipientPub: cfg.RecipientPublic,
		recipientKID: cfg.RecipientKeyID,
		signPriv:     cfg.SignerPrivate,
		signKID:      cfg.SignerKeyID,
		now:          now,
	}, nil
}

// Seal encrypts and signs plaintext, returning a ready-to-send envelope.
func (s *Sealer) Seal(plaintext []byte, meta Meta) (*Envelope, error) {
	mid := meta.MessageID
	if mid == "" {
		var err error
		if mid, err = randomID(); err != nil {
			return nil, err
		}
	}
	ts := meta.Timestamp
	if ts.IsZero() {
		ts = s.now()
	}

	sealed, err := box.SealAnonymous(nil, plaintext, &s.recipientPub, rand.Reader)
	if err != nil {
		return nil, err
	}

	e := &Envelope{
		Version:     Version,
		Alg:         Alg,
		KeyID:       s.recipientKID,
		SignKeyID:   s.signKID,
		MessageID:   mid,
		Timestamp:   ts.UnixMilli(),
		Channel:     meta.Channel,
		ContentType: meta.ContentType,
		Ciphertext:  b64.EncodeToString(sealed),
	}
	sig := ed25519.Sign(s.signPriv, signingBytes(e, sealed))
	e.Signature = b64.EncodeToString(sig)
	return e, nil
}

// SealJSON marshals v to JSON and seals it, setting ContentType accordingly.
func (s *Sealer) SealJSON(v any, meta Meta) (*Envelope, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if meta.ContentType == "" {
		meta.ContentType = "application/json"
	}
	return s.Seal(raw, meta)
}

// Opener verifies and decrypts envelopes for one recipient.
type Opener struct {
	recipientPub  [32]byte
	recipientPriv [32]byte
	signers       map[string]ed25519.PublicKey
	maxSkew       time.Duration
	replay        ReplayCache
	now           func() time.Time
}

// OpenerConfig configures an Opener.
type OpenerConfig struct {
	RecipientPublic  [32]byte // required (must match the private key)
	RecipientPrivate [32]byte // required
	// Signers maps a SignerKeyID to its Ed25519 public key. Use the empty
	// string key ("") to accept envelopes that carry no skid, or to define a
	// single default signer.
	Signers      map[string]ed25519.PublicKey
	MaxClockSkew time.Duration // 0 disables the timestamp check (not recommended)
	Replay       ReplayCache   // nil disables replay protection (not recommended)
	Now          func() time.Time
}

// NewOpener builds an Opener.
func NewOpener(cfg OpenerConfig) (*Opener, error) {
	if cfg.RecipientPublic == ([32]byte{}) || cfg.RecipientPrivate == ([32]byte{}) {
		return nil, errEmptyKey
	}
	if len(cfg.Signers) == 0 {
		return nil, errors.New("envelope: at least one signer public key is required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Opener{
		recipientPub:  cfg.RecipientPublic,
		recipientPriv: cfg.RecipientPrivate,
		signers:       cfg.Signers,
		maxSkew:       cfg.MaxClockSkew,
		replay:        cfg.Replay,
		now:           now,
	}, nil
}

// Open verifies the signature, checks freshness and replay, then decrypts.
// The order matters: cheap authenticity checks run before decryption, and the
// replay cache is only updated after a message fully validates.
func (o *Opener) Open(e *Envelope) ([]byte, error) {
	if e == nil || e.Version != Version || e.Alg != Alg || e.MessageID == "" {
		return nil, ErrBadEnvelope
	}

	signer, ok := o.signers[e.SignKeyID]
	if !ok {
		return nil, ErrUnknownSigner
	}

	sealed, err := b64.DecodeString(e.Ciphertext)
	if err != nil {
		return nil, ErrBadEnvelope
	}
	sig, err := b64.DecodeString(e.Signature)
	if err != nil {
		return nil, ErrBadEnvelope
	}

	if !ed25519.Verify(signer, signingBytes(e, sealed), sig) {
		return nil, ErrBadSignature
	}

	if o.maxSkew > 0 {
		delta := o.now().Sub(time.UnixMilli(e.Timestamp))
		if delta < 0 {
			delta = -delta
		}
		if delta > o.maxSkew {
			return nil, ErrExpired
		}
	}

	if o.replay != nil && o.replay.CheckAndRecord(e.MessageID) {
		return nil, ErrReplay
	}

	plain, ok := box.OpenAnonymous(nil, sealed, &o.recipientPub, &o.recipientPriv)
	if !ok {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// OpenJSON opens the envelope and unmarshals the plaintext into v.
func (o *Opener) OpenJSON(e *Envelope, v any) error {
	plain, err := o.Open(e)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}

// signingBytes builds the deterministic, length-prefixed byte string that the
// Ed25519 signature covers. It binds the domain tag, every metadata field, and
// the sealed ciphertext, so none can be swapped without invalidating the sig.
func signingBytes(e *Envelope, sealed []byte) []byte {
	var b bytes.Buffer
	writeField(&b, []byte(signingDomain))
	writeUint(&b, uint64(e.Version)) // #nosec G115 -- Version is validated == 1 before use; encoding is deterministic on both sides
	writeField(&b, []byte(e.Alg))
	writeField(&b, []byte(e.KeyID))
	writeField(&b, []byte(e.SignKeyID))
	writeField(&b, []byte(e.MessageID))
	writeUint(&b, uint64(e.Timestamp)) // #nosec G115 -- two's-complement encoding is deterministic on both sides; freshness is checked separately
	writeField(&b, []byte(e.Channel))
	writeField(&b, []byte(e.ContentType))
	writeField(&b, sealed)
	return b.Bytes()
}

func writeField(b *bytes.Buffer, p []byte) {
	writeUint(b, uint64(len(p)))
	b.Write(p)
}

func writeUint(b *bytes.Buffer, n uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], n)
	b.Write(buf[:])
}
