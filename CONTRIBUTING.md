# Contributing

Thanks for your interest in improving pushflo-go!

## Development

Requirements: Go 1.25 or newer.

```bash
go build ./...
go test -race ./...
go vet ./...
gofmt -l .          # must print nothing
```

CI additionally runs `staticcheck`, `govulncheck`, and `gosec`; running them
locally before opening a PR saves a round trip:

```bash
go install honnef.co/go/tools/cmd/staticcheck@latest && staticcheck ./...
go install golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./...
go install github.com/securego/gosec/v2/cmd/gosec@latest && gosec ./...
```

## Guidelines

- Keep the public API small and mirrored on the TypeScript SDK where sensible.
- Anything touching the inferred wire protocol belongs in `protocol.go`
  (WebSocket) or the top of `publisher.go` (REST) — keep it isolated there.
- Changes to the `envelope` package require tests, including negative cases
  (tampering, replay, expiry, unknown signer).
- Run `go mod tidy` before committing; CI enforces a tidy module.

## Commit / PR conventions

- One logical change per PR.
- Describe the *why*, not just the *what*.
- New features need tests and README updates.
