package pushflo

// Integration tests against the real PushFlo service. They are skipped unless
// both PUSHFLO_PUBLISH_KEY and PUSHFLO_SECRET_KEY are set:
//
//	PUSHFLO_PUBLISH_KEY=pub_... PUSHFLO_SECRET_KEY=sec_... go test -run Integration -v ./...
//
// Optional: PUSHFLO_TEST_CHANNEL (default "go-sdk-integration"),
// PUSHFLO_BASE_URL to target a non-production deployment.

import (
	"context"
	"crypto/ed25519"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/PushFlo/pushflo-go/envelope"
)

type integrationEnv struct {
	publishKey string
	secretKey  string
	baseURL    string
	channel    string
}

func requireIntegrationEnv(t *testing.T) integrationEnv {
	t.Helper()
	pub := os.Getenv("PUSHFLO_PUBLISH_KEY")
	sec := os.Getenv("PUSHFLO_SECRET_KEY")
	if pub == "" || sec == "" {
		t.Skip("integration test: set PUSHFLO_PUBLISH_KEY and PUSHFLO_SECRET_KEY to run")
	}
	ch := os.Getenv("PUSHFLO_TEST_CHANNEL")
	if ch == "" {
		ch = "go-sdk-integration"
	}
	return integrationEnv{
		publishKey: pub,
		secretKey:  sec,
		baseURL:    os.Getenv("PUSHFLO_BASE_URL"),
		channel:    ch,
	}
}

func integrationClient(t *testing.T, env integrationEnv) *Client {
	t.Helper()
	c, err := NewClient(context.Background(), ClientOptions{
		PublishKey: env.publishKey,
		BaseURL:    env.baseURL,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(c.Destroy)
	return c
}

func TestIntegrationConnect(t *testing.T) {
	env := requireIntegrationEnv(t)
	c := integrationClient(t, env)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !c.IsConnected() {
		t.Fatal("expected connected state")
	}
}

func TestIntegrationConnectBadKey(t *testing.T) {
	env := requireIntegrationEnv(t)
	c, err := NewClient(context.Background(), ClientOptions{
		PublishKey: "pub_definitely_not_a_real_key",
		BaseURL:    env.baseURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Destroy()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err == nil {
		t.Fatal("expected an error for an invalid publish key")
	} else {
		t.Logf("invalid key rejected with: %v", err)
	}
}

func TestIntegrationPublishSubscribeRoundTrip(t *testing.T) {
	env := requireIntegrationEnv(t)
	c := integrationClient(t, env)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	subscribed := make(chan struct{}, 1)
	msgCh := make(chan Message, 8)
	sub, err := c.Subscribe(env.channel, SubscriptionHandlers{
		OnSubscribed: func() { subscribed <- struct{}{} },
		OnMessage:    func(m Message) { msgCh <- m },
		OnError:      func(err error) { t.Logf("subscription error: %v", err) },
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Unsubscribe()

	select {
	case <-subscribed:
	case <-time.After(15 * time.Second):
		t.Fatal("no subscribed ack from server")
	}

	pub, err := NewPublisher(PublisherOptions{SecretKey: env.secretKey, BaseURL: env.baseURL})
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	// String nonce: large int64s lose precision through JS JSON handling.
	nonce := strconv.FormatInt(time.Now().UnixNano(), 10)
	res, err := pub.Publish(ctx, env.channel,
		map[string]any{"hello": "from-go-sdk", "nonce": nonce},
		WithEventType("integration.test"))
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	t.Logf("published: %+v", res)
	if res.ID == "" {
		t.Error("publish result has no message id — response shape mismatch?")
	}

	deadline := time.After(20 * time.Second)
	for {
		select {
		case m := <-msgCh:
			var payload struct {
				Hello string `json:"hello"`
				Nonce string `json:"nonce"`
			}
			if err := m.Unmarshal(&payload); err != nil || payload.Nonce != nonce {
				t.Logf("skipping unrelated message %s", m.ID)
				continue
			}
			if m.EventType != "integration.test" {
				t.Errorf("eventType = %q, want %q", m.EventType, "integration.test")
			}
			if m.ID == "" {
				t.Error("received message has no id — messageId field mismatch?")
			}
			t.Logf("round trip OK: id=%s eventType=%s clientId=%s", m.ID, m.EventType, m.ClientID)
			return
		case <-deadline:
			t.Fatal("published message never arrived on the subscription")
		}
	}
}

func TestIntegrationSealedRoundTrip(t *testing.T) {
	env := requireIntegrationEnv(t)
	c := integrationClient(t, env)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	rk, err := envelope.GenerateRecipientKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := envelope.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := envelope.NewSealer(envelope.SealerConfig{
		RecipientPublic: rk.Public,
		SignerPrivate:   sk.Private,
		SignerKeyID:     "it-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	opener, err := envelope.NewOpener(envelope.OpenerConfig{
		RecipientPublic:  rk.Public,
		RecipientPrivate: rk.Private,
		Signers:          map[string]ed25519.PublicKey{"it-1": sk.Public},
		MaxClockSkew:     2 * time.Minute,
		Replay:           envelope.NewMemoryReplayCache(10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}

	subscribed := make(chan struct{}, 1)
	msgCh := make(chan Message, 8)
	sub, err := c.Subscribe(env.channel, SubscriptionHandlers{
		OnSubscribed: func() { subscribed <- struct{}{} },
		OnMessage:    func(m Message) { msgCh <- m },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	select {
	case <-subscribed:
	case <-time.After(15 * time.Second):
		t.Fatal("no subscribed ack from server")
	}

	pub, err := NewPublisher(PublisherOptions{SecretKey: env.secretKey, BaseURL: env.baseURL})
	if err != nil {
		t.Fatal(err)
	}
	type secretJob struct {
		Task  string `json:"task"`
		Nonce int64  `json:"nonce"`
	}
	want := secretJob{Task: "e2e", Nonce: time.Now().UnixNano()}
	if _, err := pub.PublishSealed(ctx, env.channel, sealer, want, envelope.Meta{}); err != nil {
		t.Fatalf("PublishSealed: %v", err)
	}

	deadline := time.After(20 * time.Second)
	for {
		select {
		case m := <-msgCh:
			if m.EventType != "encrypted" {
				continue
			}
			// The relay must only ever have seen ciphertext.
			e, err := envelope.Parse(m.Content)
			if err != nil {
				t.Fatalf("published content is not an envelope: %v", err)
			}
			var got secretJob
			if err := opener.OpenJSON(e, &got); err != nil {
				t.Fatalf("open envelope: %v", err)
			}
			if got != want {
				continue // an older test message; keep looking
			}
			t.Log("sealed round trip through the live relay OK")
			return
		case <-deadline:
			t.Fatal("sealed message never arrived")
		}
	}
}
