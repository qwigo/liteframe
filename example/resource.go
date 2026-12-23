package main

import (
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/qwigo/liteframe/auth"
)

// ErrNotFound is returned when a tenant-scoped lookup misses. Handlers
// map it to HTTP 404, never 403, so the other tenant's ids are not
// distinguishable from missing ids.
var ErrNotFound = errors.New("not found")

// Resource is a tenant-owned document. Account is not taken from the
// client; it comes from AccountScope.
type Resource struct {
	ID   string
	Body string
}

type resourceKey struct {
	accountID  string
	resourceID string
}

// TenantStore is an in-memory map keyed by (accountID, resourceID).
// Lookups include the scope in the key; they do not load a row and
// compare account afterwards.
type TenantStore struct {
	mu   sync.Mutex
	docs map[resourceKey]*Resource
}

// NewTenantStore returns an empty in-memory tenant document store.
func NewTenantStore() *TenantStore {
	return &TenantStore{docs: make(map[resourceKey]*Resource)}
}

func (s *TenantStore) key(scope auth.AccountScope, resourceID string) (resourceKey, bool) {
	accountID := scope.AccountID()
	if accountID == "" || resourceID == "" {
		return resourceKey{}, false
	}
	return resourceKey{accountID: accountID, resourceID: resourceID}, true
}

// Get looks up resourceID inside the caller's account. A miss, including
// another tenant's id or an empty scope, returns ErrNotFound.
func (s *TenantStore) Get(scope auth.AccountScope, resourceID string) (*Resource, error) {
	key, ok := s.key(scope, resourceID)
	if !ok {
		return nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, ok := s.docs[key]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *doc
	return &cp, nil
}

// Put creates or replaces a document in the caller's account.
func (s *TenantStore) Put(scope auth.AccountScope, resourceID, body string) (*Resource, error) {
	key, ok := s.key(scope, resourceID)
	if !ok {
		return nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc := &Resource{ID: resourceID, Body: body}
	s.docs[key] = doc
	cp := *doc
	return &cp, nil
}

// Update replaces the body of an existing document in the caller's
// account. Another tenant's id is ErrNotFound.
func (s *TenantStore) Update(scope auth.AccountScope, resourceID, body string) (*Resource, error) {
	key, ok := s.key(scope, resourceID)
	if !ok {
		return nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, ok := s.docs[key]
	if !ok {
		return nil, ErrNotFound
	}
	doc.Body = body
	cp := *doc
	return &cp, nil
}

// Delete removes a document in the caller's account. Another tenant's
// id is ErrNotFound.
func (s *TenantStore) Delete(scope auth.AccountScope, resourceID string) error {
	key, ok := s.key(scope, resourceID)
	if !ok {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.docs[key]; !ok {
		return ErrNotFound
	}
	delete(s.docs, key)
	return nil
}

func mountDocs(mux *http.ServeMux, authn *auth.Authenticator, store *TenantStore) {
	mux.Handle("GET /docs/{id}", authn.RequireLogin(http.HandlerFunc(store.serveGet)))
	mux.Handle("PUT /docs/{id}", authn.RequireLogin(http.HandlerFunc(store.servePut)))
	mux.Handle("PATCH /docs/{id}", authn.RequireLogin(http.HandlerFunc(store.servePatch)))
	mux.Handle("DELETE /docs/{id}", authn.RequireLogin(http.HandlerFunc(store.serveDelete)))
}

func writeTenantError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

func requestScope(w http.ResponseWriter, r *http.Request) (auth.AccountScope, bool) {
	scope, ok := auth.ScopeFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.AccountScope{}, false
	}
	return scope, true
}

func readLimitedBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return "", false
	}
	return string(body), true
}

func (s *TenantStore) serveGet(w http.ResponseWriter, r *http.Request) {
	scope, ok := requestScope(w, r)
	if !ok {
		return
	}
	doc, err := s.Get(scope, r.PathValue("id"))
	if err != nil {
		writeTenantError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, doc.Body)
}

func (s *TenantStore) servePut(w http.ResponseWriter, r *http.Request) {
	scope, ok := requestScope(w, r)
	if !ok {
		return
	}
	body, ok := readLimitedBody(w, r)
	if !ok {
		return
	}
	if _, err := s.Put(scope, r.PathValue("id"), body); err != nil {
		writeTenantError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *TenantStore) servePatch(w http.ResponseWriter, r *http.Request) {
	scope, ok := requestScope(w, r)
	if !ok {
		return
	}
	body, ok := readLimitedBody(w, r)
	if !ok {
		return
	}
	if _, err := s.Update(scope, r.PathValue("id"), body); err != nil {
		writeTenantError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *TenantStore) serveDelete(w http.ResponseWriter, r *http.Request) {
	scope, ok := requestScope(w, r)
	if !ok {
		return
	}
	if err := s.Delete(scope, r.PathValue("id")); err != nil {
		writeTenantError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
