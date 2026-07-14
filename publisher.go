package pushflo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/PushFlo/pushflo-go/envelope"
)

// =============================================================================
// REST PROTOCOL — confirmed against the official @pushflodev/sdk v1.1.0
// source (src/server/PushFloServer.ts, src/server/RestClient.ts).
//
//	POST {baseURL}/api/v1/channels/{channel}/messages
//	Authorization: Bearer {secretKey}
//	Content-Type: application/json
//	body:  {"content": <any-json>, "eventType": "..."}  (default "message")
//	2xx :  {"success": true, "data": {PublishResult}}
//	4xx+:  {"error": "...", "code": "..."}
// =============================================================================

func publishPath(channel string) string {
	return "/api/v1/channels/" + channel + "/messages"
}

type publishBody struct {
	Content   json.RawMessage `json:"content"`
	EventType string          `json:"eventType,omitempty"`
}

// apiEnvelope is the standard response wrapper used by the REST API.
type apiEnvelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	// Error/Code are set on error responses.
	Error string `json:"error"`
	Code  string `json:"code"`
}

// PublisherOptions configures a Publisher. Only SecretKey is required.
type PublisherOptions struct {
	SecretKey     string        // required, "sec_..."
	BaseURL       string        // default DefaultBaseURL
	Timeout       time.Duration // per-request timeout, default 30s
	RetryAttempts int           // additional attempts on retryable errors, default 3
	Debug         bool
	HTTPClient    *http.Client // optional; overrides Timeout if set
}

// Publisher publishes messages to channels using a secret (sec_) key.
type Publisher struct {
	opts    PublisherOptions
	baseURL string
	http    *http.Client
}

// PublishResult is returned on a successful publish.
type PublishResult struct {
	ID          string `json:"id"`
	ChannelSlug string `json:"channelSlug"`
	EventType   string `json:"eventType"`
	ClientID    string `json:"clientId"`
	// Delivered is the number of subscribers the message reached.
	Delivered int `json:"delivered"`
	// CreatedAt is an ISO 8601 timestamp of when the message was published.
	CreatedAt string `json:"createdAt"`
}

// PublishOption customizes a single publish call.
type PublishOption func(*publishConfig)

type publishConfig struct {
	eventType string
}

// WithEventType sets the message event type.
func WithEventType(t string) PublishOption {
	return func(c *publishConfig) { c.eventType = t }
}

// NewPublisher builds a Publisher.
func NewPublisher(opts PublisherOptions) (*Publisher, error) {
	if strings.TrimSpace(opts.SecretKey) == "" {
		return nil, newAuthError("SecretKey is required")
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	if opts.Timeout == 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.RetryAttempts == 0 {
		opts.RetryAttempts = 3
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: opts.Timeout}
	}
	return &Publisher{
		opts:    opts,
		baseURL: strings.TrimRight(opts.BaseURL, "/"),
		http:    hc,
	}, nil
}

// Publish sends content (marshaled to JSON) to a channel.
func (p *Publisher) Publish(ctx context.Context, channel string, content any, opts ...PublishOption) (*PublishResult, error) {
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, newValidationError("content is not JSON-serializable: " + err.Error())
	}
	return p.PublishRaw(ctx, channel, raw, opts...)
}

// PublishSealed encrypts and signs v with the given Sealer, then publishes the
// resulting envelope as the message content. This is the symmetric counterpart
// to envelope.Opener on the receiving side — the relay only sees ciphertext.
func (p *Publisher) PublishSealed(ctx context.Context, channel string, sealer *envelope.Sealer, v any, meta envelope.Meta, opts ...PublishOption) (*PublishResult, error) {
	if meta.Channel == "" {
		meta.Channel = channel
	}
	env, err := sealer.SealJSON(v, meta)
	if err != nil {
		return nil, err
	}
	raw, err := env.Marshal()
	if err != nil {
		return nil, err
	}
	// Default the event type so subscribers can distinguish encrypted traffic.
	opts = append([]PublishOption{WithEventType("encrypted")}, opts...)
	return p.PublishRaw(ctx, channel, raw, opts...)
}

// PublishRaw publishes a pre-marshaled JSON content payload.
func (p *Publisher) PublishRaw(ctx context.Context, channel string, content json.RawMessage, opts ...PublishOption) (*PublishResult, error) {
	if v := ValidateChannelSlug(channel); !v.Valid {
		return nil, newValidationError(v.Error)
	}
	cfg := publishConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.eventType == "" {
		cfg.eventType = "message" // server-side default in the official SDK
	}

	body, err := json.Marshal(publishBody{Content: content, EventType: cfg.eventType})
	if err != nil {
		return nil, newValidationError(err.Error())
	}

	url := p.baseURL + publishPath(channel)

	var lastErr error
	// Total tries = 1 + RetryAttempts.
	for attempt := 0; attempt <= p.opts.RetryAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff(200*time.Millisecond, 5*time.Second, attempt)):
			}
		}

		res, err := p.doPublish(ctx, url, body)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !isRetryable(err) {
			return nil, err
		}
		p.debugf("publish attempt %d failed (retryable): %v", attempt+1, err)
	}
	return nil, lastErr
}

func (p *Publisher) doPublish(ctx context.Context, url string, body []byte) (*PublishResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, &NetworkError{&Error{Code: "network_error", Message: err.Error(), Retryable: false}}
	}
	req.Header.Set("Authorization", "Bearer "+p.opts.SecretKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.http.Do(req)
	if err != nil {
		// Transport-level failures are generally retryable.
		return nil, &NetworkError{&Error{Code: "network_error", Message: err.Error(), Retryable: true, Err: err}}
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	// Error responses carry {"error": "...", "code": "..."}.
	apiMsg := func() string {
		var env apiEnvelope
		if json.Unmarshal(respBody, &env) == nil && env.Error != "" {
			if env.Code != "" {
				return env.Code + ": " + env.Error
			}
			return env.Error
		}
		return truncate(respBody, 200)
	}

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, newAuthError("publish rejected: " + resp.Status + ": " + apiMsg())
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, &NetworkError{&Error{
			Code:      "http_error",
			Message:   fmt.Sprintf("publish failed: %s: %s", resp.Status, apiMsg()),
			Retryable: true,
		}}
	case resp.StatusCode >= 400:
		return nil, &NetworkError{&Error{
			Code:      "http_error",
			Message:   fmt.Sprintf("publish failed: %s: %s", resp.Status, apiMsg()),
			Retryable: false,
		}}
	}

	// Success responses are wrapped: {"success": true, "data": {...}}.
	var env apiEnvelope
	if err := json.Unmarshal(respBody, &env); err == nil && len(env.Data) > 0 {
		var out PublishResult
		if err := json.Unmarshal(env.Data, &out); err == nil {
			return &out, nil
		}
	}
	// Tolerate an unwrapped body for forward compatibility.
	var out PublishResult
	if err := json.Unmarshal(respBody, &out); err != nil {
		// Success status but unparseable body: the publish went through, so
		// report success with an empty result rather than retrying (which
		// would duplicate the message).
		return &PublishResult{}, nil
	}
	return &out, nil
}

func (p *Publisher) debugf(format string, args ...any) {
	if p.opts.Debug {
		fmt.Printf("[pushflo] "+format+"\n", args...)
	}
}

func isRetryable(err error) bool {
	if ne, ok := err.(*NetworkError); ok {
		return ne.Retryable
	}
	return false
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "..."
}
