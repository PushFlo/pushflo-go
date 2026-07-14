package pushflo

import "fmt"

// Error is the base error type, mirroring PushFloError in the TS SDK.
// Use errors.As to inspect the concrete kind.
type Error struct {
	Code      string
	Message   string
	Retryable bool
	// Err is an optional wrapped cause.
	Err error
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("pushflo: [%s] %s", e.Code, e.Message)
	}
	return "pushflo: " + e.Message
}

func (e *Error) Unwrap() error { return e.Err }

// baseError aliases Error for embedding: a field literally named Error would
// shadow the promoted Error() method and the wrappers would no longer satisfy
// the error interface.
type baseError = Error

// ConnectionError signals a WebSocket connection problem. Retryable.
type ConnectionError struct{ *baseError }

// AuthenticationError signals an invalid or missing API key. Not retryable.
type AuthenticationError struct{ *baseError }

// NetworkError signals an HTTP/transport failure. Retryability varies.
type NetworkError struct{ *baseError }

// ValidationError signals invalid input (e.g. a bad channel slug). Not retryable.
type ValidationError struct{ *baseError }

func newConnectionError(msg string, cause error) *ConnectionError {
	return &ConnectionError{&Error{Code: "connection_error", Message: msg, Retryable: true, Err: cause}}
}

func newAuthError(msg string) *AuthenticationError {
	return &AuthenticationError{&Error{Code: "authentication_error", Message: msg, Retryable: false}}
}

func newValidationError(msg string) *ValidationError {
	return &ValidationError{&Error{Code: "validation_error", Message: msg, Retryable: false}}
}
