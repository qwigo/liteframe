package auth

import (
	"errors"
	"testing"
	"time"
)

func TestErrNoSessionIsDistinctFromErrInvalidToken(t *testing.T) {
	if !errors.Is(ErrNoSession, ErrNoSession) {
		t.Fatal("errors.Is(ErrNoSession, ErrNoSession) = false")
	}
	if errors.Is(ErrNoSession, ErrInvalidToken) {
		t.Fatal("ErrNoSession must be distinct from ErrInvalidToken")
	}
	if errors.Is(ErrInvalidToken, ErrNoSession) {
		t.Fatal("ErrInvalidToken must be distinct from ErrNoSession")
	}
}

func TestSessionHasRequiredFields(t *testing.T) {
	s := sampleSession(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	if s.AccountID == "" || s.UserID == "" {
		t.Fatal("Session must include account and user IDs")
	}
	if s.CreatedAt.IsZero() || s.LastSeenAt.IsZero() || s.LastFullSignIn.IsZero() {
		t.Fatal("Session must include created, last-seen, and last-full-sign-in times")
	}
	if s.Rotation.CurrentID == "" || s.Rotation.CurrentAt.IsZero() {
		t.Fatal("Session must include rotation state")
	}
	if s.PublicID == "" {
		t.Fatal("Session must include a public listing ID")
	}
	_ = s.Device
	_ = s.IDHash
}

func sampleSession(now time.Time) Session {
	return Session{
		IDHash:         [32]byte{1},
		PublicID:       "pub_1",
		AccountID:      "acct_1",
		UserID:         "user_1",
		CreatedAt:      now,
		LastSeenAt:     now,
		LastFullSignIn: now,
		Rotation: RotationState{
			CurrentID: "rid_1",
			CurrentAt: now,
		},
		Device: DeviceBinding{},
	}
}
