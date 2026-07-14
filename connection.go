package pushflo

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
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

	// connectResult receives exactly one value: nil once the server's
	// "connected" frame arrives, or the error that ended the attempt.
	connectResult chan error
	// established is set once the server's "connected" frame has been seen;
	// only established connections trigger auto-reconnect on loss.
	established atomic.Bool
}

// Connect establishes the connection. It returns after the server's
// "connected" frame has been received (mirroring the official SDK, which does
// not treat socket-open as connected), or with an error on failure/timeout.
// Subsequent drops are handled by the reconnect loop when AutoReconnect is on.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	if c.state == StateConnected || c.state == StateConnecting {
		c.mu.Unlock()
		return nil
	}
	c.stopped = false
	c.attempt = 0
	c.mu.Unlock()

	err := c.connectOnce(ctx)
	if err != nil {
		c.setState(StateError)
	}
	return err
}

// connectOnce dials, starts the pumps, and waits for the server's "connected"
// frame (or an error / timeout).
func (c *Client) connectOnce(ctx context.Context) error {
	ws, err := c.dial(ctx)
	if err != nil {
		return err
	}
	wc := c.startServe(ws)

	timer := time.NewTimer(c.opts.ConnectionTimeout)
	defer timer.Stop()

	select {
	case err := <-wc.connectResult:
		return err
	case <-ctx.Done():
		wc.close(ctx.Err())
		return newConnectionError("connect canceled", ctx.Err())
	case <-timer.C:
		err := errors.New("timed out waiting for the server connected frame")
		wc.close(err)
		return newConnectionError(err.Error(), nil)
	}
}

func (c *Client) dial(ctx context.Context) (*websocket.Conn, error) {
	c.setState(StateConnecting)

	// Auth travels as the ?token= query parameter already baked into wsURL.
	dialer := websocket.Dialer{HandshakeTimeout: c.opts.ConnectionTimeout}
	ws, resp, err := dialer.DialContext(ctx, c.wsURL, nil)
	if err != nil {
		if resp != nil && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			return nil, newAuthError("connection rejected: " + resp.Status)
		}
		return nil, newConnectionError("dial failed", err)
	}
	return ws, nil
}

func (c *Client) startServe(ws *websocket.Conn) *wsConn {
	wc := &wsConn{
		ws:            ws,
		writeCh:       make(chan outboundFrame, 64),
		done:          make(chan struct{}),
		client:        c,
		connectResult: make(chan error, 1),
	}

	c.mu.Lock()
	c.current = wc
	c.mu.Unlock()

	go wc.writePump()
	go wc.readLoop()
	go wc.heartbeat(c.opts.HeartbeatInterval)

	return wc
}

// deliverConnectResult reports the outcome of the connect handshake exactly
// once; later calls are no-ops.
func (wc *wsConn) deliverConnectResult(err error) {
	select {
	case wc.connectResult <- err:
	default:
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
		wc.deliverConnectResult(newConnectionError("connection closed before connected frame", cause))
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

// readDeadline returns how long the connection may stay silent before it is
// considered dead. The heartbeat sends a ping every interval and the server
// answers with a pong, so 2x the interval of silence (the official SDK's pong
// timeout) plus scheduling slack means the connection is gone.
func (wc *wsConn) readDeadline(interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0 // heartbeat disabled: no deadline
	}
	return 2*interval + 5*time.Second
}

func (wc *wsConn) readLoop() {
	deadline := wc.readDeadline(wc.client.opts.HeartbeatInterval)
	for {
		if deadline > 0 {
			_ = wc.ws.SetReadDeadline(time.Now().Add(deadline))
		}
		var f inboundFrame
		if err := wc.ws.ReadJSON(&f); err != nil {
			wc.close(err)
			return
		}
		wc.client.dispatch(wc, f)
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
			// App-level heartbeat; the server answers with a "pong" frame.
			// The pong (like any inbound frame) refreshes the read deadline,
			// so a silent dead connection trips the deadline in readLoop.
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

	// Only connections that were fully established reconnect automatically —
	// a failed initial handshake surfaces synchronously via connectResult
	// instead (parity with the official SDK).
	if stopped || !c.opts.AutoReconnect || !wc.established.Load() {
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

		ctx, cancel := context.WithTimeout(context.Background(), 2*c.opts.ConnectionTimeout)
		err := c.connectOnce(ctx)
		cancel()
		if err == nil {
			return
		}
		c.emitError(err)
		var authErr *AuthenticationError
		if errors.As(err, &authErr) {
			// Credentials are wrong — retrying won't help.
			c.setState(StateError)
			return
		}
	}
}

func (c *Client) dispatch(wc *wsConn, f inboundFrame) {
	switch f.Type {
	case frameConnected:
		wc.established.Store(true)
		c.mu.Lock()
		if f.ClientID != "" {
			c.clientID = f.ClientID
		}
		c.attempt = 0
		cbs := append([]func(string){}, c.onConnected...)
		id := c.clientID
		c.mu.Unlock()

		c.setState(StateConnected)
		for _, fn := range cbs {
			fn(id)
		}
		// (Re-)establish subscriptions now that the server acknowledged us.
		for _, s := range c.snapshotSubs() {
			wc.send(subscribeFrame(s.channel))
		}
		wc.deliverConnectResult(nil)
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
		var err error
		if isAuthErrorCode(f.Code) {
			err = newAuthError(f.Error)
		} else {
			err = &Error{Code: f.Code, Message: f.Error}
		}
		if !wc.established.Load() {
			// Error during the connect handshake: fail Connect and drop the
			// socket rather than lingering half-open.
			wc.deliverConnectResult(err)
			wc.close(nil)
			return
		}
		c.emitError(err)
		c.mu.Lock()
		sub := c.subs[f.Channel]
		c.mu.Unlock()
		if sub != nil && sub.handlers.OnError != nil {
			sub.handlers.OnError(err)
		}
	case framePong:
		// Heartbeat acknowledgement; receiving it already refreshed the read
		// deadline in readLoop.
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
