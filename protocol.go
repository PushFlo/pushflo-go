package pushflo

import (
	"encoding/json"
	"time"
)

// =============================================================================
// INFERRED WIRE PROTOCOL — CONFIRM AGAINST THE PUSHFLO SERVER.
//
// The public TS SDK documents the *client API* but not the raw frames it sends
// over wss://api.pushflo.dev/ws. Everything in this file is a reasonable
// reconstruction based on that API (subscribe/unsubscribe/heartbeat + inbound
// message/ack/error frames). It is deliberately isolated here so you can align
// the exact field names / auth mechanism with the real server without touching
// the rest of the SDK.
//
// Three things to confirm:
//  1. Auth: is the publish key sent as a URL query param (?key=pub_...), an
//     Authorization header on the upgrade request, or a first "auth" frame?
//     (authViaQueryParam / authFrame below cover the first and third.)
//  2. Frame field names and the "type" discriminator values.
//  3. Heartbeat: does the server expect an app-level ping frame, or is a
//     WebSocket protocol-level ping/pong enough? (connection.go sends both.)
// =============================================================================

// wsPath is appended to the base host to form the WebSocket URL.
const wsPath = "/ws"

// Outbound frame "type" values.
const (
	frameAuth        = "auth"
	frameSubscribe   = "subscribe"
	frameUnsubscribe = "unsubscribe"
	framePing        = "ping"
)

// Inbound frame "type" values.
const (
	frameConnected    = "connected"
	frameMessage      = "message"
	frameSubscribed   = "subscribed"
	frameUnsubscribed = "unsubscribed"
	frameError        = "error"
	framePong         = "pong"
)

// outboundFrame is what the client sends to the server.
type outboundFrame struct {
	Type    string `json:"type"`
	Channel string `json:"channel,omitempty"`
	// ID correlates a subscribe/unsubscribe request with its ack.
	ID string `json:"id,omitempty"`
	// Key carries the publish key when auth is done via a frame (option 3).
	Key string `json:"key,omitempty"`
}

// inboundFrame is what the server sends to the client.
type inboundFrame struct {
	Type      string          `json:"type"`
	Channel   string          `json:"channel"`
	ID        string          `json:"id"`
	EventType string          `json:"eventType"`
	Content   json.RawMessage `json:"content"`
	Timestamp int64           `json:"timestamp"` // epoch millis (confirm unit)
	ClientID  string          `json:"clientId"`
	// Code/Message accompany "error" frames.
	Code    string `json:"code"`
	Message string `json:"message"`
}

// authViaQueryParam controls whether the publish key is appended to the WS URL
// as ?key=... (true) or sent as an auth frame after the socket opens (false).
// Flip to match your server. Set both false to rely on a header (see dialer).
const authViaQueryParam = true

// toMessage converts an inbound "message" frame into the public Message type.
func (f inboundFrame) toMessage() Message {
	return Message{
		ID:        f.ID,
		Channel:   f.Channel,
		EventType: f.EventType,
		Content:   f.Content,
		Timestamp: time.UnixMilli(f.Timestamp),
	}
}

func subscribeFrame(channel, id string) outboundFrame {
	return outboundFrame{Type: frameSubscribe, Channel: channel, ID: id}
}

func unsubscribeFrame(channel, id string) outboundFrame {
	return outboundFrame{Type: frameUnsubscribe, Channel: channel, ID: id}
}

func authFrame(key string) outboundFrame {
	return outboundFrame{Type: frameAuth, Key: key}
}

// authFrame is only referenced when the auth-frame variant in startServe is
// enabled; keep it compiled so flipping authViaQueryParam stays a small edit.
var _ = authFrame

func pingFrame() outboundFrame {
	return outboundFrame{Type: framePing}
}
