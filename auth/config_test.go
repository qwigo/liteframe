package auth

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func b64Key(t *testing.T, raw []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(raw)
}

func randomKey(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return b64Key(t, raw)
}

func highVarietyKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	seen := make(map[byte]struct{}, len(raw))
	for _, b := range raw {
		seen[b] = struct{}{}
	}
	if len(seen) < 16 {
		for i := range raw {
			raw[i] = byte(i)
		}
	}
	return b64Key(t, raw)
}

func validConfig(t *testing.T) Config {
	t.Helper()
	kid := "k1"
	return Config{
		Issuer:    "https://liteframe.example",
		Keys:      map[string]string{kid: highVarietyKey(t)},
		ActiveKID: kid,
	}
}

func TestNewTokenServiceRejectsInvalidSettings(t *testing.T) {
	valid := validConfig(t)
	zeros := b64Key(t, make([]byte, 32))
	repeated := b64Key(t, []byte(strings.Repeat("ab", 16)))

	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "empty issuer",
			cfg: func() Config {
				c := valid
				c.Issuer = ""
				return c
			}(),
		},
		{
			name: "nil keys",
			cfg: func() Config {
				c := valid
				c.Keys = nil
				return c
			}(),
		},
		{
			name: "empty keys",
			cfg: func() Config {
				c := valid
				c.Keys = map[string]string{}
				return c
			}(),
		},
		{
			name: "active KID missing from map",
			cfg: func() Config {
				c := valid
				c.ActiveKID = "k2"
				return c
			}(),
		},
		{
			name: "key not valid base64",
			cfg: func() Config {
				c := valid
				c.Keys = map[string]string{"k1": "%%%"}
				return c
			}(),
		},
		{
			name: "key shorter than 32 bytes",
			cfg: func() Config {
				c := valid
				c.Keys = map[string]string{"k1": randomKey(t, 31)}
				return c
			}(),
		},
		{
			name: "key all zeros",
			cfg: func() Config {
				c := valid
				c.Keys = map[string]string{"k1": zeros}
				return c
			}(),
		},
		{
			name: "key repeated pattern",
			cfg: func() Config {
				c := valid
				c.Keys = map[string]string{"k1": repeated}
				return c
			}(),
		},
		{
			name: "absolute lifetime 25h",
			cfg: func() Config {
				c := valid
				c.AbsoluteLifetime = 25 * time.Hour
				return c
			}(),
		},
		{
			name: "idle longer than absolute",
			cfg: func() Config {
				c := valid
				c.AbsoluteLifetime = time.Hour
				c.IdleTimeout = 2 * time.Hour
				return c
			}(),
		},
		{
			name: "absolute lifetime negative",
			cfg: func() Config {
				c := valid
				c.AbsoluteLifetime = -time.Hour
				return c
			}(),
		},
		{
			name: "idle timeout negative",
			cfg: func() Config {
				c := valid
				c.IdleTimeout = -time.Minute
				return c
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := NewTokenService(tc.cfg)
			if err == nil {
				t.Fatal("NewTokenService() error = nil, want rejection")
			}
			if svc != nil {
				t.Fatal("NewTokenService() service = non-nil, want nil on error")
			}
		})
	}
}

func TestNewTokenServiceAcceptsValidConfig(t *testing.T) {
	cfg := validConfig(t)
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatalf("NewTokenService() error = %v, want nil", err)
	}
	if svc == nil {
		t.Fatal("NewTokenService() service = nil")
	}
}

func TestNewTokenServiceZeroDurationsUseDefaults(t *testing.T) {
	cfg := validConfig(t)
	cfg.AbsoluteLifetime = 0
	cfg.IdleTimeout = 0
	svc, err := NewTokenService(cfg)
	if err != nil {
		t.Fatalf("NewTokenService() error = %v, want nil", err)
	}
	if svc.absolute != 12*time.Hour {
		t.Fatalf("absolute = %v, want 12h", svc.absolute)
	}
	if svc.idle != time.Hour {
		t.Fatalf("idle = %v, want 1h", svc.idle)
	}
}

func TestNewTokenServiceRejectsUnpaddedBase64(t *testing.T) {
	cfg := validConfig(t)
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	cfg.Keys = map[string]string{"k1": base64.RawStdEncoding.EncodeToString(raw)}
	if _, err := NewTokenService(cfg); err == nil {
		t.Fatal("NewTokenService() accepted RawStdEncoding key, want error")
	}
}
