package auth

import (
	"net/http"
	"strings"
	"unicode"
)

// CoarseUserAgent returns a short "Browser on OS" label. It never returns
// the raw User-Agent, including when the input contains control characters.
func CoarseUserAgent(ua string) string {
	ua = stripControl(ua)
	if ua == "" {
		return ""
	}
	browser := coarseBrowser(ua)
	osName := coarseOS(ua)
	if browser == "Unknown" && osName == "Unknown" {
		return "Unknown"
	}
	return browser + " on " + osName
}

func coarseBrowser(ua string) string {
	switch {
	case strings.Contains(ua, "Edg/") || strings.Contains(ua, "Edge/") || strings.Contains(ua, "Edge "):
		return "Edge"
	case strings.Contains(ua, "OPR/") || strings.Contains(ua, "Opera"):
		return "Opera"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/") || strings.Contains(ua, "Chrome "):
		return "Chrome"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/") || strings.Contains(ua, "Firefox "):
		return "Firefox"
	case strings.Contains(ua, "Safari/") || strings.Contains(ua, "Safari "):
		return "Safari"
	default:
		return "Unknown"
	}
}

func coarseOS(ua string) string {
	switch {
	case strings.Contains(ua, "Android"):
		return "Android"
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") || strings.Contains(ua, "iPod"):
		return "iOS"
	case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
		return "macOS"
	case strings.Contains(ua, "Windows"):
		return "Windows"
	case strings.Contains(ua, "Linux") || strings.Contains(ua, "X11"):
		return "Linux"
	default:
		return "Unknown"
	}
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// FlagCurrent marks the listing row whose PublicID matches currentPublicID
// and replaces user-agent values with coarse labels. Session IDs are never
// added.
func FlagCurrent(infos []SessionInfo, currentPublicID string) []SessionInfo {
	out := make([]SessionInfo, len(infos))
	for i, info := range infos {
		info.UserAgent = CoarseUserAgent(info.UserAgent)
		info.Current = currentPublicID != "" && info.PublicID == currentPublicID
		out[i] = info
	}
	return out
}

// ListSessions returns the caller's sessions with the current device
// flagged. It requires RequireLogin so claims and session are on context.
func (a *Authenticator) ListSessions(r *http.Request) ([]SessionInfo, error) {
	if a == nil || a.Store == nil {
		return nil, errAccountUserRequired
	}
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		return nil, ErrNoSession
	}
	infos, err := a.Store.ListForUser(r.Context(), claims.AccountID, claims.UserID)
	if err != nil {
		return nil, err
	}
	current := ""
	if sess, ok := SessionFromContext(r.Context()); ok {
		current = sess.PublicID
	}
	return FlagCurrent(infos, current), nil
}

// RevokeSession revokes another (or the current) session by public listing
// ID for the user on the request. Unknown IDs succeed.
func (a *Authenticator) RevokeSession(r *http.Request, publicID string) error {
	if a == nil || a.Store == nil {
		return errAccountUserRequired
	}
	claims, ok := ClaimsFromContext(r.Context())
	if !ok {
		return ErrNoSession
	}
	infos, err := a.Store.ListForUser(r.Context(), claims.AccountID, claims.UserID)
	if err != nil {
		return err
	}
	found := false
	for _, info := range infos {
		if info.PublicID == publicID {
			found = true
			break
		}
	}
	if err := a.Store.RevokeByPublicID(r.Context(), claims.AccountID, claims.UserID, publicID); err != nil {
		return err
	}
	if found {
		a.logSecurity(r, EventRevocation, claims.AccountID, claims.UserID)
	}
	return nil
}
