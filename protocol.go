package pushflo

import (
	"encoding/json"
	"time"
)

// =============================================================================
// WIRE PROTOCOL — confirmed against the official @pushflodev/sdk v1.1.0
// source (src/client/WebSocketManager.ts, src/types/api.ts,
// src/utils/constants.ts).
//
//   - Auth: the API key is passed on the upgrade URL as ?token=<key>.
//   - Client frames: {"type":"subscribe"|"unsubscribe"|"ping"|"ack",
//     "channel":..., "messageId":...}.
//   - Server frames: {"type":"connected"|"subscribed"|"unsubscribed"|
//     "message"|"error"|"pong", ...} — message payloads arrive in "data",
//     ids in "messageId", error text in "error".
//   - Heartbeat: the client sends an app-level "ping" every interval and the
//     server answers "pong"; no pong within 2x the interval means the
//     connection is dead.
//   - The connection counts as established only after the server's
//     "connected" frame (which carries the clientId), not on socket open.
// =============================================================================

// wsPath is appended to the base host to form the WebSocket URL.
const wsPath = "/ws"

// Outbound frame "type" values.
const (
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

// Server error codes that indicate bad credentials (retrying is pointless).
const (
	codeUnauthorized = "UNAUTHORIZED"
	codeInvalidToken = "INVALID_TOKEN"
)

// outboundFrame is what the client sends to the server (WsClientMessage).
type outboundFrame struct {
	Type    string `json:"type"`
	Channel string `json:"channel,omitempty"`
	// MessageID is used by "ack" frames.
	MessageID string `json:"messageId,omitempty"`
}

// inboundFrame is what the server sends to the client (WsServerMessage).
type inboundFrame struct {
	Type      string          `json:"type"`
	Channel   string          `json:"channel"`
	MessageID string          `json:"messageId"`
	EventType string          `json:"eventType"`
	Data      json.RawMessage `json:"data"`
	Timestamp int64           `json:"timestamp"` // epoch millis
	ClientID  string          `json:"clientId"`
	// Error/Code accompany "error" frames.
	Error string `json:"error"`
	Code  string `json:"code"`
}

// toMessage converts an inbound "message" frame into the public Message type.
func (f inboundFrame) toMessage() Message {
	return Message{
		ID:        f.MessageID,
		Channel:   f.Channel,
		EventType: f.EventType,
		ClientID:  f.ClientID,
		Content:   f.Data,
		Timestamp: time.UnixMilli(f.Timestamp),
	}
}

// isAuthErrorCode reports whether an error frame signals invalid credentials.
func isAuthErrorCode(code string) bool {
	return code == codeUnauthorized || code == codeInvalidToken
}

func subscribeFrame(channel string) outboundFrame {
	return outboundFrame{Type: frameSubscribe, Channel: channel}
}

func unsubscribeFrame(channel string) outboundFrame {
	return outboundFrame{Type: frameUnsubscribe, Channel: channel}
}

func pingFrame() outboundFrame {
	return outboundFrame{Type: framePing}
}
