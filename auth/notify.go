package auth

import (
	"context"
	"net/http"
)

// NotifyEvent names a Notifier callback. Hosts that use NotifierFunc
// switch on these values.
type NotifyEvent string

const (
	NotifyNewSignIn              NotifyEvent = "new_signin"
	NotifyReuseDetected          NotifyEvent = "reuse"
	NotifyPasswordOrEmailChanged NotifyEvent = "password_or_email_changed"
	NotifyProviderLinked         NotifyEvent = "provider_linked"
)

// EventMeta is request-derived context for notifier calls. Control
// characters are stripped. It does not include session IDs or tokens.
type EventMeta struct {
	Addr string
	UA   string
}

// Notifier is implemented by the host (typically email). A nil
// Authenticator.Notifier is treated as NopNotifier. Errors must not
// change the HTTP status of the request that triggered the notice.
type Notifier interface {
	NewSignIn(ctx context.Context, accountID, userID string, meta EventMeta) error
	ReuseDetected(ctx context.Context, accountID, userID string, meta EventMeta) error
	PasswordOrEmailChanged(ctx context.Context, accountID, userID string, meta EventMeta) error
	ProviderLinked(ctx context.Context, accountID, userID string, meta EventMeta) error
}

// NopNotifier implements Notifier as a no-op.
type NopNotifier struct{}

func (NopNotifier) NewSignIn(context.Context, string, string, EventMeta) error {
	return nil
}
func (NopNotifier) ReuseDetected(context.Context, string, string, EventMeta) error {
	return nil
}
func (NopNotifier) PasswordOrEmailChanged(context.Context, string, string, EventMeta) error {
	return nil
}
func (NopNotifier) ProviderLinked(context.Context, string, string, EventMeta) error {
	return nil
}

// NotifierFunc adapts a function to Notifier.
type NotifierFunc func(ctx context.Context, event NotifyEvent, accountID, userID string, meta EventMeta) error

func (f NotifierFunc) NewSignIn(ctx context.Context, accountID, userID string, meta EventMeta) error {
	if f == nil {
		return nil
	}
	return f(ctx, NotifyNewSignIn, accountID, userID, meta)
}

func (f NotifierFunc) ReuseDetected(ctx context.Context, accountID, userID string, meta EventMeta) error {
	if f == nil {
		return nil
	}
	return f(ctx, NotifyReuseDetected, accountID, userID, meta)
}

func (f NotifierFunc) PasswordOrEmailChanged(ctx context.Context, accountID, userID string, meta EventMeta) error {
	if f == nil {
		return nil
	}
	return f(ctx, NotifyPasswordOrEmailChanged, accountID, userID, meta)
}

func (f NotifierFunc) ProviderLinked(ctx context.Context, accountID, userID string, meta EventMeta) error {
	if f == nil {
		return nil
	}
	return f(ctx, NotifyProviderLinked, accountID, userID, meta)
}

// MultiNotifier calls each notifier in order. The first error is returned
// after every notifier has run.
type MultiNotifier []Notifier

func (m MultiNotifier) NewSignIn(ctx context.Context, accountID, userID string, meta EventMeta) error {
	return m.each(func(n Notifier) error { return n.NewSignIn(ctx, accountID, userID, meta) })
}
func (m MultiNotifier) ReuseDetected(ctx context.Context, accountID, userID string, meta EventMeta) error {
	return m.each(func(n Notifier) error { return n.ReuseDetected(ctx, accountID, userID, meta) })
}
func (m MultiNotifier) PasswordOrEmailChanged(ctx context.Context, accountID, userID string, meta EventMeta) error {
	return m.each(func(n Notifier) error { return n.PasswordOrEmailChanged(ctx, accountID, userID, meta) })
}
func (m MultiNotifier) ProviderLinked(ctx context.Context, accountID, userID string, meta EventMeta) error {
	return m.each(func(n Notifier) error { return n.ProviderLinked(ctx, accountID, userID, meta) })
}

func (m MultiNotifier) each(fn func(Notifier) error) error {
	var first error
	for _, n := range m {
		if n == nil {
			continue
		}
		if err := fn(n); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (a *Authenticator) eventMeta(r *http.Request) EventMeta {
	meta := EventMeta{}
	if r == nil || a == nil {
		return meta
	}
	ip := clientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), a.TrustedProxies)
	if ip != nil {
		meta.Addr = stripControl(ip.String())
	}
	meta.UA = stripControl(r.UserAgent())
	return meta
}

func (a *Authenticator) notify(r *http.Request, event NotifyEvent, accountID, userID string) {
	if a == nil || a.Notifier == nil {
		return
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	meta := a.eventMeta(r)
	var err error
	switch event {
	case NotifyNewSignIn:
		err = a.Notifier.NewSignIn(ctx, accountID, userID, meta)
	case NotifyReuseDetected:
		err = a.Notifier.ReuseDetected(ctx, accountID, userID, meta)
	case NotifyPasswordOrEmailChanged:
		err = a.Notifier.PasswordOrEmailChanged(ctx, accountID, userID, meta)
	case NotifyProviderLinked:
		err = a.Notifier.ProviderLinked(ctx, accountID, userID, meta)
	}
	if err != nil {
		a.logf("auth: notifier failed: %v", err)
	}
}
