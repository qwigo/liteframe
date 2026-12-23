// Command example wires TokenService and MemoryStore from the host environment.
//
// Required environment variables (no defaults, no development keys):
//
//	LITEFRAME_ISSUER         JWT iss value, e.g. https://app.example
//	LITEFRAME_ACTIVE_KID     key id used to sign new tokens
//	LITEFRAME_SESSION_KEYS   JSON object of kid → standard-base64 secret
//	                         (generate with: openssl rand -base64 32)
//
// MemoryStore is for tests and single-process development only. It cannot
// provide atomicity across processes; use a Postgres or Redis Store in
// production. Missing or invalid settings are fatal: the process must not
// start with a half-configured service.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"os"

	"github.com/qwigo/liteframe/auth"
)

func main() {
	keys, err := parseSessionKeys(os.Getenv("LITEFRAME_SESSION_KEYS"))
	if err != nil {
		log.Fatal(err)
	}
	svc, err := auth.NewTokenService(auth.Config{
		Issuer:    os.Getenv("LITEFRAME_ISSUER"),
		Keys:      keys,
		ActiveKID: os.Getenv("LITEFRAME_ACTIVE_KID"),
	})
	if err != nil {
		log.Fatal(err)
	}

	// MemoryStore is for tests and single-process development only.
	store := auth.NewMemoryStore(nil, 0, 0, nil)

	_, _ = svc, store
}

func parseSessionKeys(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
	}
	var keys map[string]string
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		return nil, errors.New("auth: LITEFRAME_SESSION_KEYS is not a JSON object of kid to base64")
	}
	return keys, nil
}
