package pushflo

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// wsTestServer runs handler for each WebSocket upgrade request.
func wsTestServer(t *testing.T, handler func(ws *websocket.Conn, r *http.Request)) *httptest.Server {
	t.Helper()
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer ws.Close()
		handler(ws, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClientConnectHandshakeAndMessageDispatch(t *testing.T) {
	gotToken := make(chan string, 1)
	srv := wsTestServer(t, func(ws *websocket.Conn, r *http.Request) {
		gotToken <- r.URL.Query().Get("token")

		// The client is only "connected" after this frame.
		_ = ws.WriteJSON(map[string]any{"type": "connected", "clientId": "c-42"})

		for {
			var f map[string]any
			if err := ws.ReadJSON(&f); err != nil {
				return
			}
			switch f["type"] {
			case "subscribe":
				ch := f["channel"].(string)
				_ = ws.WriteJSON(map[string]any{"type": "subscribed", "channel": ch})
				_ = ws.WriteJSON(map[string]any{
					"type": "message", "channel": ch, "messageId": "m-1",
					"eventType": "order.created", "clientId": "c-99",
					"data": map[string]any{"n": 1}, "timestamp": 1700000000000,
				})
			case "ping":
				_ = ws.WriteJSON(map[string]any{"type": "pong"})
			}
		}
	})

	c, err := NewClient(context.Background(), ClientOptions{
		PublishKey: "pub_test",
		BaseURL:    srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Destroy()

	connectedID := make(chan string, 1)
	c.OnConnected(func(id string) { connectedID <- id })

	if err := c.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !c.IsConnected() {
		t.Fatal("expected connected state after Connect returns")
	}
	if tok := <-gotToken; tok != "pub_test" {
		t.Errorf("auth token = %q, want %q", tok, "pub_test")
	}
	select {
	case id := <-connectedID:
		if id != "c-42" {
			t.Errorf("clientId = %q, want %q", id, "c-42")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnConnected not fired")
	}

	subscribed := make(chan struct{}, 1)
	msgCh := make(chan Message, 1)
	_, err = c.Subscribe("orders", SubscriptionHandlers{
		OnSubscribed: func() { subscribed <- struct{}{} },
		OnMessage:    func(m Message) { msgCh <- m },
	})
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-subscribed:
	case <-time.After(2 * time.Second):
		t.Fatal("OnSubscribed not fired")
	}
	select {
	case m := <-msgCh:
		if m.ID != "m-1" || m.Channel != "orders" || m.EventType != "order.created" || m.ClientID != "c-99" {
			t.Errorf("message metadata = %+v", m)
		}
		var payload struct {
			N int `json:"n"`
		}
		if err := json.Unmarshal(m.Content, &payload); err != nil || payload.N != 1 {
			t.Errorf("message content = %s (err %v)", m.Content, err)
		}
		if m.Timestamp.UnixMilli() != 1700000000000 {
			t.Errorf("timestamp = %v", m.Timestamp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnMessage not fired")
	}
}

func TestClientConnectRejectsAuthErrorFrame(t *testing.T) {
	srv := wsTestServer(t, func(ws *websocket.Conn, r *http.Request) {
		_ = ws.WriteJSON(map[string]any{"type": "error", "error": "invalid token", "code": "INVALID_TOKEN"})
		// Keep the socket open briefly; the client should close it.
		var f map[string]any
		_ = ws.ReadJSON(&f)
	})

	c, err := NewClient(context.Background(), ClientOptions{
		PublishKey: "pub_bad",
		BaseURL:    srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Destroy()

	err = c.Connect(context.Background())
	var authErr *AuthenticationError
	if !errors.As(err, &authErr) {
		t.Fatalf("expected *AuthenticationError, got %T (%v)", err, err)
	}
	if c.IsConnected() {
		t.Error("client should not be connected")
	}
}

func TestClientConnectTimesOutWithoutConnectedFrame(t *testing.T) {
	srv := wsTestServer(t, func(ws *websocket.Conn, r *http.Request) {
		// Never send the connected frame.
		var f map[string]any
		_ = ws.ReadJSON(&f)
	})

	c, err := NewClient(context.Background(), ClientOptions{
		PublishKey:        "pub_test",
		BaseURL:           srv.URL,
		ConnectionTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Destroy()

	err = c.Connect(context.Background())
	var connErr *ConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *ConnectionError, got %T (%v)", err, err)
	}
}
