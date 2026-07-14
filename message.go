package pushflo

import (
	"encoding/json"
	"time"
)

// ConnectionState mirrors the states exposed by the TypeScript SDK.
type ConnectionState string

const (
	StateDisconnected ConnectionState = "disconnected"
	StateConnecting   ConnectionState = "connecting"
	StateConnected    ConnectionState = "connected"
	StateError        ConnectionState = "error"
)

// Message is a message received on a channel.
//
// Content is kept as json.RawMessage so callers decide how to decode it — this
// is also the field the envelope layer treats as the encrypted blob when you
// wrap payloads (see the envelope package).
type Message struct {
	ID        string          `json:"id"`
	Channel   string          `json:"channel"`
	EventType string          `json:"eventType"`
	ClientID  string          `json:"clientId"`
	Content   json.RawMessage `json:"content"`
	Timestamp time.Time       `json:"timestamp"`
}

// Unmarshal decodes the message Content into v.
func (m Message) Unmarshal(v any) error {
	return json.Unmarshal(m.Content, v)
}
