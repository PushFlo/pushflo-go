package pushflo

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PushFlo/pushflo-go/envelope"
)

func TestPublishRawSuccess(t *testing.T) {
	var gotPath, gotAuth, gotCT string
	var gotBody publishBody

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		// Real server responses are wrapped: {"success": true, "data": {...}}.
		_, _ = w.Write([]byte(`{"success":true,"data":{"id":"m1","channelSlug":"orders","eventType":"order.created","delivered":3,"createdAt":"2026-07-14T00:00:00Z"}}`))
	}))
	defer srv.Close()

	p, err := NewPublisher(PublisherOptions{SecretKey: "sec_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Publish(context.Background(), "orders", map[string]any{"a": 1}, WithEventType("order.created"))
	if err != nil {
		t.Fatal(err)
	}

	if gotPath != "/api/v1/channels/orders/messages" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer sec_x" {
		t.Errorf("auth = %q", gotAuth)
	}
	if gotCT != "application/json" {
		t.Errorf("content-type = %q", gotCT)
	}
	if gotBody.EventType != "order.created" {
		t.Errorf("eventType = %q", gotBody.EventType)
	}
	if res.ID != "m1" || res.Delivered != 3 || res.ChannelSlug != "orders" {
		t.Errorf("result = %+v", res)
	}
}

func TestPublishDefaultsEventType(t *testing.T) {
	var gotBody publishBody
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"success":true,"data":{"id":"m1"}}`))
	}))
	defer srv.Close()

	p, _ := NewPublisher(PublisherOptions{SecretKey: "sec_x", BaseURL: srv.URL})
	if _, err := p.Publish(context.Background(), "orders", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if gotBody.EventType != "message" {
		t.Errorf("default eventType = %q, want %q", gotBody.EventType, "message")
	}
}

func TestPublishErrorBodySurfaced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"channel not found","code":"NOT_FOUND"}`))
	}))
	defer srv.Close()

	p, _ := NewPublisher(PublisherOptions{SecretKey: "sec_x", BaseURL: srv.URL})
	_, err := p.Publish(context.Background(), "orders", map[string]any{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "NOT_FOUND") || !strings.Contains(err.Error(), "channel not found") {
		t.Errorf("error should carry the API code and message, got %q", err.Error())
	}
}

func TestPublishRetriesThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(PublishResult{ID: "ok"})
	}))
	defer srv.Close()

	p, _ := NewPublisher(PublisherOptions{SecretKey: "sec_x", BaseURL: srv.URL, RetryAttempts: 3})
	res, err := p.Publish(context.Background(), "orders", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if res.ID != "ok" {
		t.Errorf("result = %+v", res)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Errorf("expected 3 calls, got %d", got)
	}
}

func TestPublishClientErrorNotRetried(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	p, _ := NewPublisher(PublisherOptions{SecretKey: "sec_x", BaseURL: srv.URL, RetryAttempts: 3})
	if _, err := p.Publish(context.Background(), "orders", map[string]any{}); err == nil {
		t.Fatal("expected error")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("expected 1 call (no retry), got %d", got)
	}
}

func TestPublishAuthError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	p, _ := NewPublisher(PublisherOptions{SecretKey: "sec_bad", BaseURL: srv.URL})
	_, err := p.Publish(context.Background(), "orders", map[string]any{})
	if _, ok := err.(*AuthenticationError); !ok {
		t.Fatalf("expected *AuthenticationError, got %T (%v)", err, err)
	}
}

func TestPublishSealedRoundTrip(t *testing.T) {
	rk, _ := envelope.GenerateRecipientKeyPair()
	sk, _ := envelope.GenerateSigningKeyPair()
	sealer, _ := envelope.NewSealer(envelope.SealerConfig{
		RecipientPublic: rk.Public,
		SignerPrivate:   sk.Private,
		SignerKeyID:     "executor-1",
	})
	opener, _ := envelope.NewOpener(envelope.OpenerConfig{
		RecipientPublic:  rk.Public,
		RecipientPrivate: rk.Private,
		Signers:          map[string]ed25519.PublicKey{"executor-1": sk.Public},
		MaxClockSkew:     time.Minute,
		Replay:           envelope.NewMemoryReplayCache(time.Minute),
	})

	var captured publishBody
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(PublishResult{ID: "m1"})
	}))
	defer srv.Close()

	p, _ := NewPublisher(PublisherOptions{SecretKey: "sec_x", BaseURL: srv.URL})
	if _, err := p.PublishSealed(context.Background(), "results", sealer, map[string]string{"ok": "1"}, envelope.Meta{}); err != nil {
		t.Fatal(err)
	}

	env, err := envelope.Parse(captured.Content)
	if err != nil {
		t.Fatalf("published content is not an envelope: %v", err)
	}
	var out map[string]string
	if err := opener.OpenJSON(env, &out); err != nil {
		t.Fatalf("open published envelope: %v", err)
	}
	if out["ok"] != "1" {
		t.Errorf("decrypted payload = %+v", out)
	}
}
