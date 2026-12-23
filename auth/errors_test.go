package auth

import (
	"errors"
	"io"
	"testing"
)

func TestInvalidTokenWrapsSentinelAndCause(t *testing.T) {
	err := invalidToken(io.EOF)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("errors.Is(err, ErrInvalidToken) = false, err=%v", err)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("errors.Is(err, io.EOF) = false, err=%v", err)
	}
	if errors.Unwrap(err) == nil {
		t.Fatal("Unwrap() = nil, want a cause")
	}
}
