// Command example wires TokenService, MemoryStore, Protect, SecurityHeaders,
// RequireLogin, RequireRecentAuth, ReauthHandler, login/logout, optional
// Google and Microsoft OAuth handlers, and DBSC register/refresh from the
// host environment.
//
// Required environment variables (no defaults, no development keys):
//
//	LITEFRAME_ISSUER         JWT iss value, e.g. https://app.example
//	LITEFRAME_ACTIVE_KID     key id used to sign new tokens
//	LITEFRAME_SESSION_KEYS   JSON object of kid → standard-base64 secret
//	                         (generate with: openssl rand -base64 32)
//	LITEFRAME_DBSC           set to 1 to offer device-bound sessions (off by default)
//	LITEFRAME_REDIS_URL      optional Redis URL; selected before Postgres
//	LITEFRAME_POSTGRES_DSN   optional Postgres URL; used when Redis URL is unset
//
// Optional OAuth (omit to leave provider sign-in unconfigured):
//
//	LITEFRAME_PUBLIC_BASE              public origin for OAuth redirect URIs
//	LITEFRAME_GOOGLE_CLIENT_ID
//	LITEFRAME_GOOGLE_CLIENT_SECRET
//	LITEFRAME_MICROSOFT_CLIENT_ID
//	LITEFRAME_MICROSOFT_CLIENT_SECRET
//	LITEFRAME_MICROSOFT_TENANT_ID      a specific tenant GUID, never common
//
// Host login pages must start OAuth with an <a href> and hx-boost="false".
// Do not use a form POST: CSP form-action (issue #9) blocks redirects to
// the provider. Microsoft app registrations must add auth_time as an
// optional ID token claim; missing auth_time cannot satisfy reauth.
//
// MemoryStore is for tests and single-process development only. It cannot
// provide atomicity across processes. Selection order: LITEFRAME_REDIS_URL
// selects auth/redis.Store, else LITEFRAME_POSTGRES_DSN selects
// auth/postgres.Store (hosts apply auth/postgres/schema.sql), else
// MemoryStore. Never print the Redis URL or Postgres DSN. Dockl can set
// the Redis URL when it wires sessions. MemoryLimiter is likewise
// in-process only; production hosts that run more than one process must
// share failed-attempt counters.
// Missing or invalid settings are fatal: the process must not start with
// a half-configured service.
//
// Protect wraps the whole application, including /login and /logout, and
// applies SecurityHeaders so COP 403s still carry CSP. Set Config.EnableHSTS
// in production (COP depends on HTTPS). TrustedOrigins stays empty unless
// the host lists extra origins explicitly. Hosts copy HTMXConfigMeta into
// the base layout; do not loosen script-src or style-src, and do not add
// script nonces.
//
// This example does not ship a login HTML page or user table. Hosts render
// /login and implement PasswordVerifier and IdentityLookup persistence.
// GET/PUT/PATCH/DELETE /docs/{id} is a tiny in-memory tenant resource
// keyed by (account from AccountScope, resource id). Other tenants
// receive 404, never 403.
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
	"github.com/qwigo/liteframe/auth/postgres"
	lfredis "github.com/qwigo/liteframe/auth/redis"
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
		DBSC:      os.Getenv("LITEFRAME_DBSC") == "1",
	}
	svc, err := auth.NewTokenService(cfg)
	if err != nil {
		log.Fatal(err)
	}

	store, err := sessionStore(context.Background())
	if err != nil {
		log.Fatal(err)
	}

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
	mux.Handle("POST "+auth.DBSCRegisterPath, authn.DBSCRegisterHandler())
	mux.Handle("POST "+auth.DBSCRefreshPath, authn.DBSCRefreshHandler())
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

	if err := registerOAuth(mux, authn); err != nil {
		log.Fatal(err)
	}

	docs := NewTenantStore()
	mountDocs(mux, authn, docs)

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

func registerOAuth(mux *http.ServeMux, authn *auth.Authenticator) error {
	providers := map[string]auth.ProviderConfig{}
	if id := os.Getenv("LITEFRAME_GOOGLE_CLIENT_ID"); id != "" {
		secret := os.Getenv("LITEFRAME_GOOGLE_CLIENT_SECRET")
		if secret == "" {
			return errors.New("auth: LITEFRAME_GOOGLE_CLIENT_SECRET is required when LITEFRAME_GOOGLE_CLIENT_ID is set")
		}
		providers["google"] = auth.ProviderConfig{ClientID: id, ClientSecret: secret}
	}
	if id := os.Getenv("LITEFRAME_MICROSOFT_CLIENT_ID"); id != "" {
		secret := os.Getenv("LITEFRAME_MICROSOFT_CLIENT_SECRET")
		tenant := os.Getenv("LITEFRAME_MICROSOFT_TENANT_ID")
		if secret == "" {
			return errors.New("auth: LITEFRAME_MICROSOFT_CLIENT_SECRET is required when LITEFRAME_MICROSOFT_CLIENT_ID is set")
		}
		if tenant == "" {
			return errors.New("auth: LITEFRAME_MICROSOFT_TENANT_ID is required when LITEFRAME_MICROSOFT_CLIENT_ID is set")
		}
		providers["microsoft"] = auth.ProviderConfig{
			ClientID:     id,
			ClientSecret: secret,
			TenantID:     tenant,
		}
	}
	if len(providers) == 0 {
		return nil
	}
	publicBase := os.Getenv("LITEFRAME_PUBLIC_BASE")
	if publicBase == "" {
		publicBase = os.Getenv("LITEFRAME_ISSUER")
	}
	oauth, err := auth.NewOAuth(context.Background(), authn, auth.OAuthConfig{
		PublicBase: publicBase,
		Providers:  providers,
		// MemoryIdentity, MemoryInvitationStore, and MemoryFlowStore are
		// in-process only. Production hosts persist (iss, sub) with a
		// unique constraint and share unfinished flows across processes.
		Identity:    auth.NewMemoryIdentity(),
		Invitations: auth.NewMemoryInvitationStore(nil),
	})
	if err != nil {
		return err
	}
	mux.Handle("GET /oauth/{provider}/start", oauth.StartHandler())
	mux.Handle("GET /oauth/{provider}/callback", oauth.CallbackHandler())
	mux.Handle("POST /oauth/link", authn.RequireLogin(authn.RequireRecentAuth(0, oauth.LinkHandler())))
	return nil
}

func sessionStore(ctx context.Context) (auth.Store, error) {
	if url := os.Getenv("LITEFRAME_REDIS_URL"); url != "" {
		return lfredis.Open(ctx, url, nil, 0, 0, nil)
	}
	dsn := os.Getenv("LITEFRAME_POSTGRES_DSN")
	if dsn == "" {
		return auth.NewMemoryStore(nil, 0, 0, nil), nil
	}
	return postgres.Open(ctx, dsn, nil, 0, 0, nil)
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
