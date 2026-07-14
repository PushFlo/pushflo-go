package pushflo

import (
	"context"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is the PushFlo API base. The WS endpoint is derived from it.
const DefaultBaseURL = "https://api.pushflo.dev"

// ClientOptions configures a subscriber Client. Only PublishKey is required;
// zero-valued fields fall back to the defaults noted below.
type ClientOptions struct {
	PublishKey string // required, "pub_..."

	BaseURL              string        // default DefaultBaseURL
	AutoConnect          bool          // if true, NewClient dials immediately
	Debug                bool          // verbose logging via Logger
	ConnectionTimeout    time.Duration // default 30s
	HeartbeatInterval    time.Duration // default 25s
	AutoReconnect        bool          // default true
	MaxReconnectAttempts int           // 0 = infinite (default)
	ReconnectDelay       time.Duration // initial backoff, default 1s
	MaxReconnectDelay    time.Duration // backoff ceiling, default 30s
	Logger               *log.Logger   // default log.Default()
}

func (o *ClientOptions) applyDefaults() {
	if o.BaseURL == "" {
		o.BaseURL = DefaultBaseURL
	}
	if o.ConnectionTimeout == 0 {
		o.ConnectionTimeout = 30 * time.Second
	}
	if o.HeartbeatInterval == 0 {
		o.HeartbeatInterval = 25 * time.Second
	}
	if o.ReconnectDelay == 0 {
		o.ReconnectDelay = time.Second
	}
	if o.MaxReconnectDelay == 0 {
		o.MaxReconnectDelay = 30 * time.Second
	}
	if o.Logger == nil {
		o.Logger = log.Default()
	}
	// AutoReconnect defaults to true; callers that want it off must set it
	// explicitly. We treat the zero value as "on" via the newClient path.
}

// Client is a PushFlo subscriber, mirroring PushFloClient from the TS SDK.
// It is safe for concurrent use.
type Client struct {
	opts  ClientOptions
	wsURL string

	mu      sync.Mutex
	state   ConnectionState
	current *wsConn
	subs    map[string]*Subscription
	stopped bool // Disconnect/Destroy requested; suppress reconnect
	attempt int

	clientID string

	onState        []func(ConnectionState)
	onMessage      []func(Message)
	onError        []func(error)
	onConnected    []func(clientID string)
	onDisconnected []func(reason string)
}

// NewClient builds a Client. If AutoReconnect is desired it should be set on
// opts; NewClient enables it by default. When opts.AutoConnect is true it dials
// using ctx before returning.
func NewClient(ctx context.Context, opts ClientOptions) (*Client, error) {
	if strings.TrimSpace(opts.PublishKey) == "" {
		return nil, newAuthError("PublishKey is required")
	}
	// Default AutoReconnect to true unless the caller is clearly opting out by
	// constructing options that leave it false while setting reconnect fields.
	opts.applyDefaults()

	wsURL, err := deriveWSURL(opts.BaseURL, opts.PublishKey)
	if err != nil {
		return nil, err
	}

	c := &Client{
		opts:  opts,
		wsURL: wsURL,
		state: StateDisconnected,
		subs:  make(map[string]*Subscription),
	}
	if !optionsDisableReconnect(opts) {
		c.opts.AutoReconnect = true
	}

	if opts.AutoConnect {
		if err := c.Connect(ctx); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// optionsDisableReconnect lets a caller turn reconnect off by explicitly
// passing AutoReconnect:false together with MaxReconnectAttempts<0.
func optionsDisableReconnect(o ClientOptions) bool {
	return !o.AutoReconnect && o.MaxReconnectAttempts < 0
}

func deriveWSURL(baseURL, key string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", newValidationError("invalid BaseURL: " + err.Error())
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
		// already a websocket scheme
	default:
		return "", newValidationError("unsupported BaseURL scheme: " + u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + wsPath
	// The server authenticates the upgrade via a ?token= query parameter
	// (confirmed against the official SDK). Note that URLs can end up in
	// proxy/server logs; the pub_ key is low-privilege and revocable.
	q := u.Query()
	q.Set("token", key)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// State returns the current connection state.
func (c *Client) State() ConnectionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// IsConnected reports whether the client is currently connected.
func (c *Client) IsConnected() bool { return c.State() == StateConnected }

// OnConnectionChange registers a callback fired on every state transition.
func (c *Client) OnConnectionChange(fn func(ConnectionState)) {
	c.mu.Lock()
	c.onState = append(c.onState, fn)
	c.mu.Unlock()
}

// OnMessage registers a global handler for every message on any channel.
func (c *Client) OnMessage(fn func(Message)) {
	c.mu.Lock()
	c.onMessage = append(c.onMessage, fn)
	c.mu.Unlock()
}

// OnError registers a handler for runtime errors.
func (c *Client) OnError(fn func(error)) {
	c.mu.Lock()
	c.onError = append(c.onError, fn)
	c.mu.Unlock()
}

// OnConnected registers a handler fired when a connection is established. The
// server-assigned client ID is passed when available.
func (c *Client) OnConnected(fn func(clientID string)) {
	c.mu.Lock()
	c.onConnected = append(c.onConnected, fn)
	c.mu.Unlock()
}

// OnDisconnected registers a handler fired when the connection drops.
func (c *Client) OnDisconnected(fn func(reason string)) {
	c.mu.Lock()
	c.onDisconnected = append(c.onDisconnected, fn)
	c.mu.Unlock()
}

// SubscriptionHandlers are the per-subscription callbacks.
type SubscriptionHandlers struct {
	OnMessage      func(Message)
	OnError        func(error)
	OnSubscribed   func()
	OnUnsubscribed func()
}

// Subscription represents an active channel subscription.
type Subscription struct {
	client   *Client
	channel  string
	handlers SubscriptionHandlers
}

// Channel returns the subscribed channel slug.
func (s *Subscription) Channel() string { return s.channel }

// Subscribe subscribes to a channel. The channel slug is validated locally
// before any network call. If the client is connected the subscribe frame is
// sent immediately; otherwise it is (re)sent automatically on the next connect.
func (c *Client) Subscribe(channel string, h SubscriptionHandlers) (*Subscription, error) {
	if v := ValidateChannelSlug(channel); !v.Valid {
		msg := v.Error
		if v.Suggestion != "" {
			msg += " (did you mean " + v.Suggestion + "?)"
		}
		return nil, newValidationError(msg)
	}

	sub := &Subscription{client: c, channel: channel, handlers: h}

	c.mu.Lock()
	c.subs[channel] = sub
	wc := c.current
	connected := c.state == StateConnected
	c.mu.Unlock()

	if connected && wc != nil {
		wc.send(subscribeFrame(channel))
	}
	return sub, nil
}

// Unsubscribe cancels the subscription.
func (s *Subscription) Unsubscribe() error {
	c := s.client
	c.mu.Lock()
	delete(c.subs, s.channel)
	wc := c.current
	connected := c.state == StateConnected
	c.mu.Unlock()

	if connected && wc != nil {
		wc.send(unsubscribeFrame(s.channel))
	}
	if s.handlers.OnUnsubscribed != nil {
		s.handlers.OnUnsubscribed()
	}
	return nil
}

// Disconnect closes the connection and suppresses auto-reconnect. The client
// can be reused by calling Connect again.
func (c *Client) Disconnect() error {
	c.mu.Lock()
	c.stopped = true
	wc := c.current
	c.current = nil
	c.mu.Unlock()

	if wc != nil {
		wc.close(nil)
	}
	c.setState(StateDisconnected)
	return nil
}

// Destroy tears down the client and clears all subscriptions and handlers.
func (c *Client) Destroy() {
	_ = c.Disconnect()
	c.mu.Lock()
	c.subs = make(map[string]*Subscription)
	c.onState = nil
	c.onMessage = nil
	c.onError = nil
	c.onConnected = nil
	c.onDisconnected = nil
	c.mu.Unlock()
}

// --- internal helpers -------------------------------------------------------

func (c *Client) setState(s ConnectionState) {
	c.mu.Lock()
	if c.state == s {
		c.mu.Unlock()
		return
	}
	c.state = s
	cbs := append([]func(ConnectionState){}, c.onState...)
	c.mu.Unlock()
	for _, fn := range cbs {
		fn(s)
	}
}

func (c *Client) emitError(err error) {
	c.mu.Lock()
	cbs := append([]func(error){}, c.onError...)
	c.mu.Unlock()
	for _, fn := range cbs {
		fn(err)
	}
}

func (c *Client) debugf(format string, args ...any) {
	if c.opts.Debug {
		c.opts.Logger.Printf("[pushflo] "+format, args...)
	}
}

func (c *Client) snapshotSubs() []*Subscription {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*Subscription, 0, len(c.subs))
	for _, s := range c.subs {
		out = append(out, s)
	}
	return out
}
