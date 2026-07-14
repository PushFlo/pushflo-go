package pushflo

import (
	"context"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// wsConn owns a single underlying WebSocket connection and its goroutines.
// All writes funnel through writeCh so there is exactly one writer, as gorilla
// requires.
type wsConn struct {
	ws      *websocket.Conn
	writeCh chan outboundFrame
	done    chan struct{}
	once    sync.Once
	client  *Client
}

// Connect establishes the first connection. The initial dial is synchronous so
// callers observe authentication/connection errors directly; subsequent drops
// are handled by the reconnect loop when AutoReconnect is enabled.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	if c.state == StateConnected || c.state == StateConnecting {
		c.mu.Unlock()
		return nil
	}
	c.stopped = false
	c.attempt = 0
	c.mu.Unlock()

	ws, err := c.dial(ctx)
	if err != nil {
		c.setState(StateError)
		return err
	}
	c.startServe(ws)
	return nil
}

func (c *Client) dial(ctx context.Context) (*websocket.Conn, error) {
	c.setState(StateConnecting)

	dialer := websocket.Dialer{HandshakeTimeout: c.opts.ConnectionTimeout}
	header := http.Header{}
	if !authViaQueryParam {
		// INFERRED auth option 2 (header). Confirm the header name/scheme with
		// the server, or switch to the auth-frame path in startServe.
		header.Set("Authorization", "Bearer "+c.opts.PublishKey)
	}

	ws, resp, err := dialer.DialContext(ctx, c.wsURL, header)
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return nil, newAuthError("connection rejected: " + resp.Status)
		}
		return nil, newConnectionError("dial failed", err)
	}
	return ws, nil
}

func (c *Client) startServe(ws *websocket.Conn) {
	wc := &wsConn{
		ws:      ws,
		writeCh: make(chan outboundFrame, 64),
		done:    make(chan struct{}),
		client:  c,
	}

	c.mu.Lock()
	c.current = wc
	c.attempt = 0
	c.mu.Unlock()

	go wc.writePump()
	go wc.readLoop()
	go wc.heartbeat(c.opts.HeartbeatInterval)

	// INFERRED auth option 3 (first frame). Enable if your server expects the
	// key in-band rather than via query param/header:
	//   if !authViaQueryParam { wc.send(authFrame(c.opts.PublishKey)) }

	c.setState(StateConnected)

	c.mu.Lock()
	cbs := append([]func(string){}, c.onConnected...)
	id := c.clientID
	c.mu.Unlock()
	for _, fn := range cbs {
		fn(id)
	}

	// Re-establish any existing subscriptions.
	for _, s := range c.snapshotSubs() {
		wc.send(subscribeFrame(s.channel, s.channel))
	}
}

func (wc *wsConn) send(f outboundFrame) {
	select {
	case wc.writeCh <- f:
	case <-wc.done:
	}
}

func (wc *wsConn) close(cause error) {
	wc.once.Do(func() {
		close(wc.done)
		_ = wc.ws.Close()
		wc.client.handleConnLost(wc, cause)
	})
}

func (wc *wsConn) writePump() {
	for {
		select {
		case <-wc.done:
			return
		case f := <-wc.writeCh:
			_ = wc.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := wc.ws.WriteJSON(f); err != nil {
				wc.close(err)
				return
			}
		}
	}
}

func (wc *wsConn) readLoop() {
	for {
		var f inboundFrame
		if err := wc.ws.ReadJSON(&f); err != nil {
			wc.close(err)
			return
		}
		wc.client.dispatch(f)
	}
}

func (wc *wsConn) heartbeat(interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-wc.done:
			return
		case <-t.C:
			// App-level heartbeat. Gorilla auto-replies to protocol-level pings
			// during Read, so we only emit our own keepalive here. Confirm the
			// server actually expects a "ping" frame; if not, this is harmless.
			wc.send(pingFrame())
		}
	}
}

func (c *Client) handleConnLost(wc *wsConn, cause error) {
	c.mu.Lock()
	if c.current == wc {
		c.current = nil
	}
	stopped := c.stopped
	c.mu.Unlock()

	reason := ""
	if cause != nil {
		reason = cause.Error()
		c.emitError(newConnectionError("connection lost", cause))
	}

	c.mu.Lock()
	cbs := append([]func(string){}, c.onDisconnected...)
	c.mu.Unlock()
	for _, fn := range cbs {
		fn(reason)
	}

	c.setState(StateDisconnected)

	if stopped || !c.opts.AutoReconnect {
		return
	}
	go c.reconnectLoop()
}

func (c *Client) reconnectLoop() {
	for {
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			return
		}
		c.attempt++
		attempt := c.attempt
		c.mu.Unlock()

		if c.opts.MaxReconnectAttempts > 0 && attempt > c.opts.MaxReconnectAttempts {
			c.emitError(newConnectionError("max reconnect attempts exceeded", nil))
			c.setState(StateError)
			return
		}

		delay := backoff(c.opts.ReconnectDelay, c.opts.MaxReconnectDelay, attempt)
		c.debugf("reconnecting in %s (attempt %d)", delay, attempt)
		time.Sleep(delay)

		c.mu.Lock()
		stopped := c.stopped
		c.mu.Unlock()
		if stopped {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), c.opts.ConnectionTimeout)
		ws, err := c.dial(ctx)
		cancel()
		if err != nil {
			c.emitError(err)
			if _, ok := err.(*AuthenticationError); ok {
				// Credentials are wrong — retrying won't help.
				c.setState(StateError)
				return
			}
			continue
		}
		c.startServe(ws)
		return
	}
}

func (c *Client) dispatch(f inboundFrame) {
	switch f.Type {
	case frameConnected:
		if f.ClientID != "" {
			c.mu.Lock()
			c.clientID = f.ClientID
			c.mu.Unlock()
		}
	case frameMessage:
		msg := f.toMessage()
		c.mu.Lock()
		global := append([]func(Message){}, c.onMessage...)
		sub := c.subs[f.Channel]
		c.mu.Unlock()
		for _, fn := range global {
			fn(msg)
		}
		if sub != nil && sub.handlers.OnMessage != nil {
			sub.handlers.OnMessage(msg)
		}
	case frameSubscribed:
		c.mu.Lock()
		sub := c.subs[f.Channel]
		c.mu.Unlock()
		if sub != nil && sub.handlers.OnSubscribed != nil {
			sub.handlers.OnSubscribed()
		}
	case frameUnsubscribed:
		c.mu.Lock()
		sub := c.subs[f.Channel]
		c.mu.Unlock()
		if sub != nil && sub.handlers.OnUnsubscribed != nil {
			sub.handlers.OnUnsubscribed()
		}
	case frameError:
		err := &Error{Code: f.Code, Message: f.Message}
		c.emitError(err)
		c.mu.Lock()
		sub := c.subs[f.Channel]
		c.mu.Unlock()
		if sub != nil && sub.handlers.OnError != nil {
			sub.handlers.OnError(err)
		}
	case framePong:
		// heartbeat acknowledgement; nothing to do.
	default:
		c.debugf("unhandled frame type %q", f.Type)
	}
}

// backoff returns an exponential delay with full jitter, clamped to max.
func backoff(base, max time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = time.Second
	}
	d := base
	for i := 1; i < attempt && d < max; i++ {
		d *= 2
		if d > max {
			d = max
			break
		}
	}
	if d > max {
		d = max
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(half)+1)) // #nosec G404 -- reconnect jitter, not security-sensitive
}
