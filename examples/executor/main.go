// Command executor is a reference API-test executor: it subscribes to a control
// channel, decrypts each pushed job with the envelope layer, runs the HTTP
// request(s) locally with full timing capture, and prints a structured result.
//
// This is the shape of the v1 agent described in the design: PushFlo is only an
// (untrusted) transport; the payloads are end-to-end encrypted and signed.
//
// Env:
//
//	PUSHFLO_PUBLISH_KEY   pub_...
//	CONTROL_CHANNEL       e.g. executor-<id>
//	RECIPIENT_PUBLIC      base64 (this executor's X25519 public key)
//	RECIPIENT_PRIVATE     base64 (this executor's X25519 private key)
//	SIGNER_PUBLIC         base64 (the cloud's Ed25519 signing public key)
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"time"

	pushflo "github.com/PushFlo/pushflo-go"
	"github.com/PushFlo/pushflo-go/envelope"
)

// --- the cloud <-> executor contract (keep in sync with the manager) --------

type RequestSpec struct {
	Method             string              `json:"method"`
	URL                string              `json:"url"`
	Headers            map[string][]string `json:"headers,omitempty"`
	Query              map[string][]string `json:"query,omitempty"`
	BodyBase64         string              `json:"bodyBase64,omitempty"`
	TimeoutMS          int                 `json:"timeoutMs,omitempty"`
	FollowRedirects    bool                `json:"followRedirects,omitempty"`
	InsecureSkipVerify bool                `json:"insecureSkipVerify,omitempty"`
}

type Job struct {
	JobID    string        `json:"jobId"`
	Requests []RequestSpec `json:"requests"`
}

type Timing struct {
	DNSMs     float64 `json:"dnsMs"`
	ConnectMs float64 `json:"connectMs"`
	TLSMs     float64 `json:"tlsMs"`
	TTFBMs    float64 `json:"ttfbMs"`
	TotalMs   float64 `json:"totalMs"`
}

type ResponseResult struct {
	Status        int                 `json:"status"`
	Headers       map[string][]string `json:"headers,omitempty"`
	BodyBase64    string              `json:"bodyBase64,omitempty"`
	BodyTruncated bool                `json:"bodyTruncated"`
	Timing        Timing              `json:"timing"`
	ErrorKind     string              `json:"errorKind,omitempty"` // "", dns, connect, tls, timeout, http
	ErrorMessage  string              `json:"errorMessage,omitempty"`
}

const maxBodyBytes = 1 << 20 // 1 MiB cap

func main() {
	key := mustEnv("PUSHFLO_PUBLISH_KEY")
	channel := mustEnv("CONTROL_CHANNEL")

	recipientPub, err := envelope.DecodeKey32(mustEnv("RECIPIENT_PUBLIC"))
	must(err)
	recipientPriv, err := envelope.DecodeKey32(mustEnv("RECIPIENT_PRIVATE"))
	must(err)
	signerPub, err := envelope.DecodeSigningPublic(mustEnv("SIGNER_PUBLIC"))
	must(err)

	opener, err := envelope.NewOpener(envelope.OpenerConfig{
		RecipientPublic:  recipientPub,
		RecipientPrivate: recipientPriv,
		// The map key must match the SignerKeyID the cloud sets on the Sealer.
		Signers:      map[string]ed25519.PublicKey{"cloud-1": signerPub},
		MaxClockSkew: 2 * time.Minute,
		Replay:       envelope.NewMemoryReplayCache(10 * time.Minute),
	})
	must(err)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	client, err := pushflo.NewClient(ctx, pushflo.ClientOptions{PublishKey: key, Debug: true})
	must(err)
	defer client.Destroy()

	ag := &agent{opener: opener}
	ag.maybeSetupReturnPath() // enabled only if the result env vars are present

	must(client.Connect(ctx))

	_, err = client.Subscribe(channel, pushflo.SubscriptionHandlers{
		OnSubscribed: func() { log.Println("listening on", channel) },
		OnMessage:    func(m pushflo.Message) { ag.handle(ctx, m) },
		OnError:      func(err error) { log.Println("sub error:", err) },
	})
	must(err)

	<-ctx.Done()
}

// agent bundles the receive side (opener) with an optional encrypted return
// path (publisher + sealer to the cloud).
type agent struct {
	opener        *envelope.Opener
	publisher     *pushflo.Publisher
	resultSealer  *envelope.Sealer
	resultChannel string
}

// maybeSetupReturnPath wires the result path if PUSHFLO_SECRET_KEY, RESULT_CHANNEL,
// CLOUD_PUBLIC and EXECUTOR_SIGN_PRIVATE are all set. Otherwise results are just
// printed.
func (a *agent) maybeSetupReturnPath() {
	secret := os.Getenv("PUSHFLO_SECRET_KEY")
	resultCh := os.Getenv("RESULT_CHANNEL")
	cloudPubStr := os.Getenv("CLOUD_PUBLIC")
	signPrivStr := os.Getenv("EXECUTOR_SIGN_PRIVATE")
	if secret == "" || resultCh == "" || cloudPubStr == "" || signPrivStr == "" {
		log.Println("return path disabled (set PUSHFLO_SECRET_KEY, RESULT_CHANNEL, CLOUD_PUBLIC, EXECUTOR_SIGN_PRIVATE to enable)")
		return
	}

	cloudPub, err := envelope.DecodeKey32(cloudPubStr)
	must(err)
	signPriv, err := envelope.DecodeSigningPrivate(signPrivStr)
	must(err)

	sealer, err := envelope.NewSealer(envelope.SealerConfig{
		RecipientPublic: cloudPub,
		SignerPrivate:   signPriv,
		SignerKeyID:     "executor-1",
	})
	must(err)
	pub, err := pushflo.NewPublisher(pushflo.PublisherOptions{SecretKey: secret})
	must(err)

	a.publisher = pub
	a.resultSealer = sealer
	a.resultChannel = resultCh
	log.Printf("return path enabled -> %q", resultCh) // #nosec G706 -- %q escapes control characters
}

func (a *agent) handle(ctx context.Context, m pushflo.Message) {
	env, err := envelope.Parse(m.Content)
	if err != nil {
		log.Println("not an envelope:", err)
		return
	}
	var job Job
	if err := a.opener.OpenJSON(env, &job); err != nil {
		// Rejected forgeries, replays, and expired messages land here.
		log.Println("reject job:", err)
		return
	}

	for i, spec := range job.Requests {
		res := execute(spec)

		if a.publisher != nil {
			// Encrypt the result to the cloud and publish it back over PushFlo.
			// For large bodies you would instead POST to a result endpoint and
			// publish only a pointer.
			_, err := a.publisher.PublishSealed(ctx, a.resultChannel, a.resultSealer, res, envelope.Meta{
				MessageID: fmt.Sprintf("%s-%d", job.JobID, i),
			})
			if err != nil {
				log.Println("publish result:", err)
			}
			continue
		}

		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Printf("job=%s req=%d\n%s\n", job.JobID, i, out)
	}
}

func execute(spec RequestSpec) ResponseResult {
	timeout := 30 * time.Second
	if spec.TimeoutMS > 0 {
		timeout = time.Duration(spec.TimeoutMS) * time.Millisecond
	}

	u, err := url.Parse(spec.URL)
	if err != nil {
		return ResponseResult{ErrorKind: "http", ErrorMessage: "bad url: " + err.Error()}
	}
	if len(spec.Query) > 0 {
		q := u.Query()
		for k, vs := range spec.Query {
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		u.RawQuery = q.Encode()
	}

	var body io.Reader
	if spec.BodyBase64 != "" {
		raw, err := base64.StdEncoding.DecodeString(spec.BodyBase64)
		if err != nil {
			return ResponseResult{ErrorKind: "http", ErrorMessage: "bad body: " + err.Error()}
		}
		body = bytesReader(raw)
	}

	req, err := http.NewRequest(spec.Method, u.String(), body)
	if err != nil {
		return ResponseResult{ErrorKind: "http", ErrorMessage: err.Error()}
	}
	for k, vs := range spec.Headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	var t Timing
	var start, dnsStart, connStart, tlsStart time.Time
	start = time.Now()
	trace := &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone:              func(httptrace.DNSDoneInfo) { t.DNSMs = msSince(dnsStart) },
		ConnectStart:         func(string, string) { connStart = time.Now() },
		ConnectDone:          func(string, string, error) { t.ConnectMs = msSince(connStart) },
		TLSHandshakeStart:    func() { tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { t.TLSMs = msSince(tlsStart) },
		GotFirstResponseByte: func() { t.TTFBMs = msSince(start) },
	}
	req = req.WithContext(httptrace.WithClientTrace(context.Background(), trace))

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			if spec.FollowRedirects {
				return nil
			}
			return http.ErrUseLastResponse // capture the 3xx instead of chasing it
		},
		Transport: &http.Transport{
			// #nosec G402 -- per-request opt-in from an authenticated, E2E-encrypted job spec;
			// used to probe endpoints with self-signed certs. Defaults to full verification.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: spec.InsecureSkipVerify},
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return ResponseResult{ErrorKind: classifyErr(err), ErrorMessage: err.Error(), Timing: t}
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxBodyBytes+1)
	raw, _ := io.ReadAll(limited)
	truncated := len(raw) > maxBodyBytes
	if truncated {
		raw = raw[:maxBodyBytes]
	}
	t.TotalMs = msSince(start)

	return ResponseResult{
		Status:        resp.StatusCode,
		Headers:       resp.Header,
		BodyBase64:    base64.StdEncoding.EncodeToString(raw),
		BodyTruncated: truncated,
		Timing:        t,
	}
}

// --- small helpers ----------------------------------------------------------

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("set %s", k)
	}
	return v
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func msSince(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(time.Since(t).Microseconds()) / 1000.0
}

// classifyErr maps a transport error to a coarse, structured kind so the cloud
// can reason about failures without string-matching.
func classifyErr(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "tls"
	}
	if os.IsTimeout(err) {
		return "timeout"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Timeout() {
		return "timeout"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "connect"
	}
	return "http"
}
