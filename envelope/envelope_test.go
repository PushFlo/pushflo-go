package envelope

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"testing"
	"time"
)

func newPair(t *testing.T) (*RecipientKeyPair, *SigningKeyPair) {
	t.Helper()
	rk, err := GenerateRecipientKeyPair()
	if err != nil {
		t.Fatalf("recipient keygen: %v", err)
	}
	sk, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("signer keygen: %v", err)
	}
	return rk, sk
}

func newSealerOpener(t *testing.T, rk *RecipientKeyPair, sk *SigningKeyPair, skew time.Duration) (*Sealer, *Opener) {
	t.Helper()
	s, err := NewSealer(SealerConfig{
		RecipientPublic: rk.Public,
		SignerPrivate:   sk.Private,
		SignerKeyID:     "cloud-1",
	})
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	o, err := NewOpener(OpenerConfig{
		RecipientPublic:  rk.Public,
		RecipientPrivate: rk.Private,
		Signers:          map[string]ed25519.PublicKey{"cloud-1": sk.Public},
		MaxClockSkew:     skew,
		Replay:           NewMemoryReplayCache(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("NewOpener: %v", err)
	}
	return s, o
}

func TestRoundTripJSON(t *testing.T) {
	rk, sk := newPair(t)
	s, o := newSealerOpener(t, rk, sk, time.Minute)

	env, err := s.Seal([]byte("the secret payload"), Meta{Channel: "executor-1"})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Simulate transport as JSON.
	wire, err := env.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := Parse(wire)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	plain, err := o.Open(got)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(plain) != "the secret payload" {
		t.Fatalf("plaintext mismatch: %q", plain)
	}
}

func TestSealJSONOpenJSON(t *testing.T) {
	rk, sk := newPair(t)
	s, o := newSealerOpener(t, rk, sk, time.Minute)

	type job struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	}
	in := job{Method: "GET", URL: "https://api.example.com/health"}
	env, err := s.SealJSON(in, Meta{Channel: "executor-1"})
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	if env.ContentType != "application/json" {
		t.Fatalf("expected json content type, got %q", env.ContentType)
	}
	var out job
	if err := o.OpenJSON(env, &out); err != nil {
		t.Fatalf("OpenJSON: %v", err)
	}
	if out != in {
		t.Fatalf("round trip mismatch: %+v != %+v", out, in)
	}
}

func TestTamperedMetadataRejected(t *testing.T) {
	rk, sk := newPair(t)
	s, o := newSealerOpener(t, rk, sk, time.Minute)

	env, _ := s.Seal([]byte("x"), Meta{Channel: "executor-1"})
	env.Channel = "executor-2" // relay tries to reroute

	if _, err := o.Open(env); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature, got %v", err)
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	rk, sk := newPair(t)
	s, o := newSealerOpener(t, rk, sk, time.Minute)

	env, _ := s.Seal([]byte("x"), Meta{Channel: "executor-1"})
	// Flip a character in the base64 ciphertext.
	b := []byte(env.Ciphertext)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	env.Ciphertext = string(b)

	if _, err := o.Open(env); err == nil {
		t.Fatalf("expected error for tampered ciphertext, got nil")
	}
}

func TestUnknownSignerRejected(t *testing.T) {
	rk, sk := newPair(t)
	s, _ := newSealerOpener(t, rk, sk, time.Minute)

	_, other := newPair(t)
	o, _ := NewOpener(OpenerConfig{
		RecipientPublic:  rk.Public,
		RecipientPrivate: rk.Private,
		Signers:          map[string]ed25519.PublicKey{"someone-else": other.Public},
		MaxClockSkew:     time.Minute,
		Replay:           NewMemoryReplayCache(time.Minute),
	})

	env, _ := s.Seal([]byte("x"), Meta{})
	if _, err := o.Open(env); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("expected ErrUnknownSigner, got %v", err)
	}
}

func TestWrongSignerKeyRejected(t *testing.T) {
	rk, sk := newPair(t)
	s, _ := newSealerOpener(t, rk, sk, time.Minute)

	_, wrong := newPair(t)
	o, _ := NewOpener(OpenerConfig{
		RecipientPublic:  rk.Public,
		RecipientPrivate: rk.Private,
		// Same skid, but the wrong public key.
		Signers:      map[string]ed25519.PublicKey{"cloud-1": wrong.Public},
		MaxClockSkew: time.Minute,
		Replay:       NewMemoryReplayCache(time.Minute),
	})

	env, _ := s.Seal([]byte("x"), Meta{})
	if _, err := o.Open(env); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature, got %v", err)
	}
}

func TestExpiredRejected(t *testing.T) {
	rk, sk := newPair(t)
	// Sealer clock is 10 minutes in the past.
	past := time.Now().Add(-10 * time.Minute)
	s, _ := NewSealer(SealerConfig{
		RecipientPublic: rk.Public,
		SignerPrivate:   sk.Private,
		SignerKeyID:     "cloud-1",
		Now:             func() time.Time { return past },
	})
	o, _ := NewOpener(OpenerConfig{
		RecipientPublic:  rk.Public,
		RecipientPrivate: rk.Private,
		Signers:          map[string]ed25519.PublicKey{"cloud-1": sk.Public},
		MaxClockSkew:     time.Minute,
		Replay:           NewMemoryReplayCache(time.Minute),
	})

	env, _ := s.Seal([]byte("x"), Meta{})
	if _, err := o.Open(env); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}

func TestReplayRejected(t *testing.T) {
	rk, sk := newPair(t)
	s, o := newSealerOpener(t, rk, sk, time.Minute)

	env, _ := s.Seal([]byte("x"), Meta{})
	if _, err := o.Open(env); err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if _, err := o.Open(env); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay on second Open, got %v", err)
	}
}

func TestKeyEncodingRoundTrip(t *testing.T) {
	rk, sk := newPair(t)

	pub, err := DecodeKey32(EncodePublicKey(rk.Public))
	if err != nil || pub != rk.Public {
		t.Fatalf("recipient public key round trip failed: %v", err)
	}
	spub, err := DecodeSigningPublic(EncodeSigningPublic(sk.Public))
	if err != nil || !spub.Equal(sk.Public) {
		t.Fatalf("signing public key round trip failed: %v", err)
	}
}

func TestReplayCacheBoundedEviction(t *testing.T) {
	c := NewMemoryReplayCacheWithLimit(time.Hour, 100)
	for i := 0; i < 1000; i++ {
		if c.CheckAndRecord("id-" + strconv.Itoa(i)) {
			t.Fatalf("unexpected replay hit at %d", i)
		}
	}
	if got := c.Len(); got > 100 {
		t.Errorf("cache size = %d, want <= 100", got)
	}
	// The most recent id must still be tracked.
	if !c.CheckAndRecord("id-999") {
		t.Error("most recent id should be a replay hit")
	}
	// An evicted (oldest) id is forgotten — documented trade-off of the bound.
	if c.CheckAndRecord("id-0") != false {
		t.Log("id-0 unexpectedly still tracked (harmless)")
	}
}
