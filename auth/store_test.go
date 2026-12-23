package auth

import (
	"encoding/json"
	"errors"
	"strings"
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

func TestStoreInterfaceAndSessionInfoOmitSecrets(t *testing.T) {
	var _ Store
	var _ PrincipalStatus
	in := CreateSession{AccountID: "acct_1", UserID: "user_1"}
	if in.AccountID == "" || in.UserID == "" {
		t.Fatal("CreateSession must carry account and user IDs")
	}

	info := SessionInfo{
		PublicID:    "pub_1",
		CreatedAt:   time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC),
		LastSeenAt:  time.Date(2026, 12, 23, 20, 1, 0, 0, time.UTC),
		UserAgent:   "Chrome on Linux",
		DeviceBound: false,
		Current:     true,
	}
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, forbidden := range []string{
		"session_id", "sid", "id_hash", "idhash", "IDHash",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("SessionInfo JSON must not include %q: %s", forbidden, s)
		}
	}
	if !strings.Contains(s, "pub_1") {
		t.Fatalf("SessionInfo JSON missing public ID: %s", s)
	}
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
