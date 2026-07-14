package pushflo

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ErrNotImplemented is returned by the management surface until it is built out.
var ErrNotImplemented = errors.New("pushflo: management API not implemented yet")

// DefaultConsoleURL is the PushFlo Console API base, used for channel and
// project management (the realtime API at DefaultBaseURL only handles
// publish/subscribe and message history).
const DefaultConsoleURL = "https://console.pushflo.dev"

// Management performs privileged channel/project/history operations using a
// management (mgmt_) key. It is intentionally separate from Publisher so the
// high-privilege key and its larger API surface stay out of the common publish
// path — an executor or a publish-only service never links this.
//
// This is a deliberate stub: the method set mirrors the TS SDK server client so
// the privilege boundary and call sites exist now, but the REST calls are TODO
// until there is a real need to drive these programmatically.
type Management struct {
	opts ManagementOptions
}

// ManagementOptions configures a Management client.
type ManagementOptions struct {
	ManagementKey string // required, "mgmt_..."
	// BaseURL defaults to DefaultConsoleURL: channel/project CRUD lives on
	// the Console API, not the realtime API (confirmed against the official
	// SDK's PushFloServer).
	BaseURL string
	Timeout time.Duration
	Debug   bool
}

// NewManagement builds a Management client.
func NewManagement(opts ManagementOptions) (*Management, error) {
	if strings.TrimSpace(opts.ManagementKey) == "" {
		return nil, newAuthError("ManagementKey is required")
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultConsoleURL
	}
	return &Management{opts: opts}, nil
}

// --- types (parity with the TS SDK) ----------------------------------------

type Pagination struct {
	Page       int `json:"page"`
	PageSize   int `json:"pageSize"`
	Total      int `json:"total"`
	TotalPages int `json:"totalPages"`
}

type Channel struct {
	Name         string `json:"name"`
	Slug         string `json:"slug"`
	Description  string `json:"description,omitempty"`
	IsPrivate    bool   `json:"isPrivate"`
	MessageCount int    `json:"messageCount"`
}

type ChannelInput struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description,omitempty"`
	IsPrivate   bool   `json:"isPrivate,omitempty"`
}

type Project struct {
	Name            string `json:"name"`
	Slug            string `json:"slug"`
	Description     string `json:"description,omitempty"`
	ChannelCount    int    `json:"channelCount"`
	CredentialCount int    `json:"credentialCount"`
}

// --- stubbed operations -----------------------------------------------------
// Each returns ErrNotImplemented. Fill these in against the REST API when a
// concrete need arises; keep request/response shapes in sync with the server
// (ideally generated from a shared schema) so the Go and TS SDKs don't drift.

func (m *Management) ListChannels(ctx context.Context, page, pageSize int) ([]Channel, *Pagination, error) {
	return nil, nil, ErrNotImplemented
}

func (m *Management) GetChannel(ctx context.Context, slug string) (*Channel, error) {
	return nil, ErrNotImplemented
}

func (m *Management) CreateChannel(ctx context.Context, in ChannelInput) (*Channel, error) {
	return nil, ErrNotImplemented
}

func (m *Management) UpdateChannel(ctx context.Context, slug string, in ChannelInput) (*Channel, error) {
	return nil, ErrNotImplemented
}

func (m *Management) DeleteChannel(ctx context.Context, slug string) error {
	return ErrNotImplemented
}

func (m *Management) GetMessageHistory(ctx context.Context, channel string, page, pageSize int) ([]Message, *Pagination, error) {
	return nil, nil, ErrNotImplemented
}

func (m *Management) ListProjects(ctx context.Context) ([]Project, *Pagination, error) {
	return nil, nil, ErrNotImplemented
}

func (m *Management) CreateProject(ctx context.Context, in Project) (*Project, error) {
	return nil, ErrNotImplemented
}
