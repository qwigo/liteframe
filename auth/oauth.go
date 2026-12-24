package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	ProviderGoogle       = "google"
	ProviderMicrosoft    = "microsoft"
	googleIssuerURL      = "https://accounts.google.com"
	googleAuthTimeClaims = `{"id_token":{"auth_time":{"essential":true}}}`
)

// OAuthFailedMessage is the generic browser message for every OAuth
// protocol failure. Distinct reasons are written to logs only.
const OAuthFailedMessage = "Sign-in failed."

// OAuthNotLinkedMessage is returned when the verified (iss, sub) pair is
// not linked to a host account. Anonymous callbacks never create users.
const OAuthNotLinkedMessage = "This account is not linked."

// MissingAuthTimeMessage is returned when provider reauth is requested
// but the ID token has no auth_time claim. That sign-in is not recent.
const MissingAuthTimeMessage = "Recent sign-in could not be confirmed because the identity provider did not return auth_time."

var errOAuthPublicBase = errors.New("auth: public base URL is required")

// ProviderConfig is runtime OAuth client configuration. Secrets come from
// the host environment; they are never read from the repository.
type ProviderConfig struct {
	ClientID     string
	ClientSecret string
	// Issuer is the OIDC issuer URL. Empty Google configs use
	// https://accounts.google.com. Tests point this at a local fake.
	// Microsoft hosts should leave this empty so TenantID builds the
	// issuer; tests may set it to a fake provider.
	Issuer string
	// TenantID is required for Microsoft. common, organizations, and
	// consumers are rejected.
	TenantID string
}

// OAuthConfig constructs an OAuth helper. Identity and Invitations are
// required for callback and linking; Flows defaults to MemoryFlowStore.
type OAuthConfig struct {
	PublicBase    string
	Providers     map[string]ProviderConfig
	Identity      IdentityLookup
	Invitations   InvitationStore
	Flows         FlowStore
	Clock         Clock
	HTTPClient    *http.Client
	MaxFlowsPerIP int
}

// InvitationStore consumes a single-use invitation. browserFlowID is the
// __Host-oauth-tx value (or session binding) so the token cannot be
// completed from another browser.
type InvitationStore interface {
	Consume(ctx context.Context, token, browserFlowID string) (accountID, userID string, err error)
}

// InvitationFlowBinder binds an unused invitation to a browser OAuth
// flow ID. StartHandler calls BindFlow when the invitations store
// implements it so Consume can require that same ID.
type InvitationFlowBinder interface {
	BindFlow(token, flowID string) error
}

// ErrInvitationInvalid is returned when an invitation is missing, expired,
// already used, or bound to a different browser.
var ErrInvitationInvalid = errors.New("auth: invitation is invalid")

// OAuth handles /oauth/{provider}/start and /oauth/{provider}/callback.
type OAuth struct {
	auth        *Authenticator
	publicBase  string
	providers   map[string]*oauthProvider
	identity    IdentityLookup
	invitations InvitationStore
	flows       FlowStore
	pending     *pendingLinkStore
	clock       Clock
	client      *http.Client
	maxFlows    int
}

type oauthProvider struct {
	name     string
	kind     string
	issuer   string
	clientID string
	secret   string
	oidc     *oidc.Provider
}

// NewOAuth discovers each provider and returns handlers. Construction
// fails closed on missing issuer, client ID, or discovery errors.
func NewOAuth(ctx context.Context, a *Authenticator, cfg OAuthConfig) (*OAuth, error) {
	if a == nil {
		return nil, errors.New("auth: authenticator is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBase), "/")
	if base == "" {
		return nil, errOAuthPublicBase
	}
	if len(cfg.Providers) == 0 {
		return nil, errors.New("auth: at least one OAuth provider is required")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = RealClock{}
	}
	flows := cfg.Flows
	if flows == nil {
		flows = NewMemoryFlowStore(clock)
	}
	maxFlows := cfg.MaxFlowsPerIP
	if maxFlows <= 0 {
		maxFlows = OAuthMaxFlowsPerIP
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	discCtx := oidc.ClientContext(ctx, client)

	providers := make(map[string]*oauthProvider, len(cfg.Providers))
	for name, pc := range cfg.Providers {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, errors.New("auth: provider name is required")
		}
		if strings.TrimSpace(pc.ClientID) == "" {
			return nil, fmt.Errorf("auth: provider %q is missing client id", name)
		}
		kind := providerKind(name, pc)
		issuer, err := resolveIssuer(kind, pc)
		if err != nil {
			return nil, err
		}
		oidcProv, err := oidc.NewProvider(discCtx, issuer)
		if err != nil {
			return nil, fmt.Errorf("auth: discover %q: %w", name, err)
		}
		providers[name] = &oauthProvider{
			name:     name,
			kind:     kind,
			issuer:   issuer,
			clientID: pc.ClientID,
			secret:   pc.ClientSecret,
			oidc:     oidcProv,
		}
	}

	return &OAuth{
		auth:        a,
		publicBase:  base,
		providers:   providers,
		identity:    cfg.Identity,
		invitations: cfg.Invitations,
		flows:       flows,
		pending:     newPendingLinkStore(clock),
		clock:       clock,
		client:      client,
		maxFlows:    maxFlows,
	}, nil
}

func providerKind(name string, pc ProviderConfig) string {
	if strings.TrimSpace(pc.TenantID) != "" {
		return ProviderMicrosoft
	}
	n := strings.ToLower(strings.TrimSpace(name))
	if n == ProviderMicrosoft || strings.HasPrefix(n, ProviderMicrosoft) {
		return ProviderMicrosoft
	}
	return ProviderGoogle
}

func resolveIssuer(kind string, pc ProviderConfig) (string, error) {
	if iss := strings.TrimRight(strings.TrimSpace(pc.Issuer), "/"); iss != "" {
		if kind == ProviderMicrosoft {
			if _, err := MicrosoftIssuer(pc.TenantID); err != nil {
				return "", err
			}
		}
		return iss, nil
	}
	if kind == ProviderMicrosoft {
		return MicrosoftIssuer(pc.TenantID)
	}
	if kind == ProviderGoogle {
		return googleIssuerURL, nil
	}
	return "", errors.New("auth: issuer is required")
}

// MicrosoftIssuer builds the tenant-specific v2 issuer. Tenant IDs
// common, organizations, and consumers are rejected.
func MicrosoftIssuer(tenantID string) (string, error) {
	id := strings.TrimSpace(tenantID)
	switch strings.ToLower(id) {
	case "", "common", "organizations", "consumers":
		return "", errMicrosoftTenant
	}
	if strings.Contains(id, "/") || strings.Contains(id, " ") {
		return "", errMicrosoftTenant
	}
	return "https://login.microsoftonline.com/" + id + "/v2.0", nil
}

var errMicrosoftTenant = errors.New("auth: Microsoft tenant id must be a specific tenant, not common, organizations, or consumers")

func (o *OAuth) callbackURL(provider string) string {
	return o.publicBase + "/oauth/" + provider + "/callback"
}

func (o *OAuth) oauth2Config(p *oauthProvider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.secret,
		RedirectURL:  o.callbackURL(p.name),
		Endpoint:     p.oidc.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID},
	}
}

type pendingLink struct {
	Iss, Sub  string
	AccountID string
	UserID    string
	SessionID string
	ExpiresAt time.Time
}

type pendingLinkStore struct {
	mu    sync.Mutex
	clock Clock
	items map[string]pendingLink
}

func newPendingLinkStore(clock Clock) *pendingLinkStore {
	if clock == nil {
		clock = RealClock{}
	}
	return &pendingLinkStore{clock: clock, items: make(map[string]pendingLink)}
}

// StartHandler returns GET /oauth/{provider}/start.
func (o *OAuth) StartHandler() http.Handler {
	return http.HandlerFunc(o.serveStart)
}

func (o *OAuth) serveStart(w http.ResponseWriter, r *http.Request) {
	setAuthCacheHeaders(w)
	if o == nil || o.flows == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	name := r.PathValue("provider")
	p, ok := o.providers[name]
	if !ok {
		http.NotFound(w, r)
		return
	}

	ip := "unknown"
	if o.auth != nil {
		parsed := clientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), o.auth.TrustedProxies)
		if parsed != nil {
			ip = parsed.String()
		}
	}
	plainID := rand.Text()
	state := rand.Text()
	nonce := rand.Text()
	verifier := oauth2.GenerateVerifier()
	flow := Flow{
		Provider:   name,
		Next:       SafeNext(r.URL.Query().Get("next")),
		Verifier:   verifier,
		Nonce:      nonce,
		State:      state,
		ExpiresAt:  o.clock.Now().Add(OAuthFlowTTL),
		ClientIP:   ip,
		Reauth:     truthyHX(r.URL.Query().Get("reauth")),
		Invitation: strings.TrimSpace(r.URL.Query().Get("invitation")),
	}
	accepted, err := saveFlowUnderLimit(r.Context(), o.flows, plainID, flow, o.maxFlows)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !accepted {
		if o.auth != nil {
			o.auth.logSecurity(r, EventRateLimited, "", "")
		}
		writeRateLimited(w, OAuthFlowTTL)
		return
	}
	if flow.Invitation != "" {
		if b, ok := o.invitations.(InvitationFlowBinder); ok {
			// Bind after the flow is stored so a rejected start does not
			// consume the invitation. A bind error (used or already bound)
			// is left for Consume on callback so the browser sees
			// OAuthFailedMessage, not an unlinked identity.
			_ = b.BindFlow(flow.Invitation, plainID)
		}
	}

	opts := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce),
	}
	if p.kind == ProviderGoogle {
		opts = append(opts, oauth2.SetAuthURLParam("claims", googleAuthTimeClaims))
	}
	if flow.Reauth {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"))
	}

	SetOAuthTxCookie(w, plainID)
	http.Redirect(w, r, o.oauth2Config(p).AuthCodeURL(state, opts...), http.StatusFound)
}

// CallbackHandler returns GET /oauth/{provider}/callback.
func (o *OAuth) CallbackHandler() http.Handler {
	return http.HandlerFunc(o.serveCallback)
}

func (o *OAuth) serveCallback(w http.ResponseWriter, r *http.Request) {
	setAuthCacheHeaders(w)
	ClearOAuthTxCookie(w)
	if o == nil || o.auth == nil || o.flows == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	name := r.PathValue("provider")
	p, ok := o.providers[name]
	if !ok {
		o.failCallback(w, r, OAuthFailedMessage, "unknown provider")
		return
	}

	txID, ok := ReadOAuthTxCookie(r)
	if !ok {
		o.failCallback(w, r, OAuthFailedMessage, "missing oauth-tx cookie")
		return
	}
	flow, ok, err := o.flows.Take(r.Context(), txID)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !ok {
		o.failCallback(w, r, OAuthFailedMessage, "missing or expired flow")
		return
	}
	if flow.Provider != name {
		o.failCallback(w, r, OAuthFailedMessage, "provider mismatch")
		return
	}
	if flow.State == "" || r.URL.Query().Get("state") != flow.State {
		o.failCallback(w, r, OAuthFailedMessage, "state mismatch")
		return
	}
	if iss := r.URL.Query().Get("iss"); iss != "" && iss != p.issuer {
		o.failCallback(w, r, OAuthFailedMessage, "iss parameter mismatch")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		o.failCallback(w, r, OAuthFailedMessage, "missing code")
		return
	}

	ctx := oidc.ClientContext(r.Context(), o.client)
	tok, err := o.oauth2Config(p).Exchange(ctx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		o.failCallback(w, r, OAuthFailedMessage, "token exchange")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		o.failCallback(w, r, OAuthFailedMessage, "missing id_token")
		return
	}
	// Access and refresh tokens are intentionally not stored.

	idt, err := p.oidc.Verifier(&oidc.Config{
		ClientID:             p.clientID,
		SupportedSigningAlgs: []string{oidc.RS256},
		Now:                  o.clock.Now,
	}).Verify(ctx, rawID)
	if err != nil {
		o.failCallback(w, r, OAuthFailedMessage, "id token verify")
		return
	}
	if idt.Nonce == "" || idt.Nonce != flow.Nonce {
		o.failCallback(w, r, OAuthFailedMessage, "nonce mismatch")
		return
	}

	if flow.Reauth {
		o.completeProviderReauth(w, r, flow, idt)
		return
	}

	o.finishIdentity(w, r, flow, idt, txID)
}

func (o *OAuth) finishIdentity(w http.ResponseWriter, r *http.Request, flow Flow, idt *oidc.IDToken, txID string) {
	if o.identity == nil {
		o.failCallback(w, r, OAuthFailedMessage, "identity lookup is not configured")
		return
	}

	accountID, userID, err := o.identity.Find(r.Context(), idt.Issuer, idt.Subject)
	if err == nil {
		if err := o.auth.CompleteLogin(w, r, accountID, userID, flow.Next, http.SameSiteLaxMode); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		o.auth.logSecurity(r, EventSignInSuccess, accountID, userID)
		o.auth.notify(r, NotifyNewSignIn, accountID, userID)
		return
	}
	if !errors.Is(err, ErrIdentityNotLinked) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	if flow.Invitation != "" && o.invitations != nil {
		accountID, userID, err = o.invitations.Consume(r.Context(), flow.Invitation, txID)
		if err != nil {
			o.failCallback(w, r, OAuthFailedMessage, "invitation")
			return
		}
		if err := o.identity.Link(r.Context(), accountID, userID, idt.Issuer, idt.Subject); err != nil {
			o.failCallback(w, r, OAuthFailedMessage, "link invitation identity")
			return
		}
		o.auth.notify(r, NotifyProviderLinked, accountID, userID)
		if err := o.auth.CompleteLogin(w, r, accountID, userID, flow.Next, http.SameSiteLaxMode); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		o.auth.logSecurity(r, EventSignInSuccess, accountID, userID)
		o.auth.notify(r, NotifyNewSignIn, accountID, userID)
		return
	}

	if claims, sess, _, err := o.auth.lookupSession(r); err == nil && claims != nil && sess != nil {
		o.pending.put(sess.AccountID, sess.UserID, claims.SessionID, idt.Issuer, idt.Subject)
		http.Redirect(w, r, SafeNext(flow.Next), http.StatusSeeOther)
		return
	}

	o.failCallback(w, r, OAuthNotLinkedMessage, "identity not linked")
}

func (o *OAuth) failCallback(w http.ResponseWriter, r *http.Request, message, reason string) {
	if o != nil && o.auth != nil {
		o.auth.logf("auth: oauth callback failed: %s", reason)
		o.auth.logSecurity(r, EventSignInFailure, "", "")
	}
	q := url.Values{}
	q.Set("error", message)
	http.Redirect(w, r, "/login?"+q.Encode(), http.StatusSeeOther)
}

func (o *OAuth) completeProviderReauth(w http.ResponseWriter, r *http.Request, flow Flow, idt *oidc.IDToken) {
	claims, sess, _, err := o.auth.lookupSession(r)
	if err != nil || claims == nil || sess == nil {
		o.failCallback(w, r, OAuthFailedMessage, "reauth requires a session")
		return
	}

	authTime, ok, err := idTokenAuthTime(idt)
	if err != nil {
		o.failCallback(w, r, OAuthFailedMessage, "id token claims")
		return
	}
	if !ok {
		o.failCallback(w, r, MissingAuthTimeMessage, "missing auth_time")
		return
	}
	now := o.clock.Now()
	if now.Sub(authTime) > DefaultRecentAuthMaxAge || authTime.After(now.Add(tokenLeeway)) {
		o.failCallback(w, r, OAuthFailedMessage, "auth_time is not recent")
		return
	}

	if o.identity == nil {
		o.failCallback(w, r, OAuthFailedMessage, "identity lookup is not configured")
		return
	}
	accountID, userID, err := o.identity.Find(r.Context(), idt.Issuer, idt.Subject)
	if err != nil {
		o.failCallback(w, r, OAuthFailedMessage, "reauth identity")
		return
	}
	if accountID != claims.AccountID || userID != claims.UserID ||
		accountID != sess.AccountID || userID != sess.UserID {
		o.failCallback(w, r, OAuthFailedMessage, "reauth principal mismatch")
		return
	}
	if err := o.auth.CompleteLogin(w, r, accountID, userID, flow.Next, http.SameSiteLaxMode); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
}

func idTokenAuthTime(idt *oidc.IDToken) (time.Time, bool, error) {
	var raw map[string]any
	if err := idt.Claims(&raw); err != nil {
		return time.Time{}, false, err
	}
	v, ok := raw["auth_time"]
	if !ok || v == nil {
		return time.Time{}, false, nil
	}
	var unix int64
	switch t := v.(type) {
	case float64:
		unix = int64(t)
	case int64:
		unix = t
	case json.Number:
		n, err := t.Int64()
		if err != nil {
			return time.Time{}, false, err
		}
		unix = n
	default:
		return time.Time{}, false, nil
	}
	if unix <= 0 {
		return time.Time{}, false, nil
	}
	return time.Unix(unix, 0), true, nil
}

func (s *pendingLinkStore) put(accountID, userID, sessionID, iss, sub string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[sessionID] = pendingLink{
		Iss:       iss,
		Sub:       sub,
		AccountID: accountID,
		UserID:    userID,
		SessionID: sessionID,
		ExpiresAt: s.clock.Now().Add(OAuthFlowTTL),
	}
}

func (s *pendingLinkStore) take(sessionID string) (pendingLink, bool) {
	if s == nil {
		return pendingLink{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.items[sessionID]
	if !ok {
		return pendingLink{}, false
	}
	delete(s.items, sessionID)
	if !p.ExpiresAt.IsZero() && !s.clock.Now().Before(p.ExpiresAt) {
		return pendingLink{}, false
	}
	return p, true
}

// LinkHandler is POST /oauth/link. Hosts must wrap it with RequireLogin
// and RequireRecentAuth. It links a provider identity verified in this
// browser (pending from callback) to the current session user.
func (o *OAuth) LinkHandler() http.Handler {
	return http.HandlerFunc(o.serveLink)
}

func (o *OAuth) serveLink(w http.ResponseWriter, r *http.Request) {
	setAuthCacheHeaders(w)
	if o == nil || o.auth == nil || o.identity == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	claims, ok := ClaimsFromContext(r.Context())
	sess, okSess := SessionFromContext(r.Context())
	if !ok || !okSess || claims == nil || sess == nil {
		writeUnauthenticated(w, r, false)
		return
	}
	pending, ok := o.pending.take(claims.SessionID)
	if !ok {
		o.failCallback(w, r, OAuthFailedMessage, "no pending identity")
		return
	}
	if pending.AccountID != claims.AccountID || pending.UserID != claims.UserID ||
		pending.AccountID != sess.AccountID || pending.UserID != sess.UserID {
		o.failCallback(w, r, OAuthFailedMessage, "pending identity session mismatch")
		return
	}
	if err := o.identity.Link(r.Context(), claims.AccountID, claims.UserID, pending.Iss, pending.Sub); err != nil {
		o.failCallback(w, r, OAuthFailedMessage, "link identity")
		return
	}
	o.auth.notify(r, NotifyProviderLinked, claims.AccountID, claims.UserID)
	next := "/"
	if err := r.ParseForm(); err == nil {
		next = SafeNext(r.FormValue("next"))
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
