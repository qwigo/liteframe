// Command example wires TokenService, MemoryStore, Protect, RequireLogin,
// RequireRecentAuth, ReauthHandler, and login/logout handlers from the
// host environment.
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
// production. MemoryLimiter is likewise in-process only; production hosts
// that run more than one process must share failed-attempt counters.
// Missing or invalid settings are fatal: the process must not start with
// a half-configured service.
//
// Protect wraps the whole application, including /login and /logout. Set
// Config.EnableHSTS in production (COP depends on HTTPS). TrustedOrigins
// stays empty unless the host lists extra origins explicitly.
//
// This example does not ship a login HTML page or user table. Hosts render
// /login and implement PasswordVerifier.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/qwigo/liteframe/auth"
)

func main() {
	keys, err := parseSessionKeys(os.Getenv("LITEFRAME_SESSION_KEYS"))
	if err != nil {
		log.Fatal(err)
	}
	cfg := auth.Config{
		Issuer:    os.Getenv("LITEFRAME_ISSUER"),
		Keys:      keys,
		ActiveKID: os.Getenv("LITEFRAME_ACTIVE_KID"),
	}
	svc, err := auth.NewTokenService(cfg)
	if err != nil {
		log.Fatal(err)
	}

	// MemoryStore is for tests and single-process development only.
	store := auth.NewMemoryStore(nil, 0, 0, nil)

	authn := &auth.Authenticator{
		Tokens:   svc,
		Store:    store,
		Verifier: exampleVerifier{},
		Limiter:  auth.NewMemoryLimiter(nil, 0),
	}

	mux := http.NewServeMux()
	mux.Handle("POST /login", authn.LoginHandler())
	mux.Handle("POST /logout", authn.LogoutHandler())
	mux.Handle("POST /reauth", authn.ReauthHandler())
	mux.Handle("GET /secret", authn.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := auth.ClaimsFromContext(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, claims.AccountID)
	})))
	// Hosts wrap sensitive actions with RequireRecentAuth. liteframe has
	// no billing routes; this stub stands in for a settings change.
	mux.Handle("POST /settings/email", authn.RequireLogin(authn.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))))
	mux.Handle("GET /sessions", authn.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		infos, err := authn.ListSessions(r)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(infos); err != nil {
			return
		}
	})))

	handler, err := auth.Protect(mux, cfg.OriginConfig())
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              "localhost:8080",
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

type exampleVerifier struct{}

func (exampleVerifier) Verify(ctx context.Context, email, password string) (string, string, error) {
	auth.DummyCompare(password)
	return "", "", auth.ErrInvalidCredentials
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
