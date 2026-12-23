package auth

import (
	"net/url"
	"path"
	"strings"
	"unicode"
)

const maxNextLen = 2048

// SafeNext returns a same-site relative path suitable for a redirect
// Location. Rejected inputs become "/".
func SafeNext(raw string) string {
	if raw == "" || len(raw) > maxNextLen {
		return "/"
	}
	if raw[0] != '/' {
		return "/"
	}
	if strings.HasPrefix(raw, "//") {
		return "/"
	}
	if hasUnsafeChars(raw) {
		return "/"
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "/"
	}
	if u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return "/"
	}
	if u.Path == "" || u.Path[0] != '/' || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	if hasUnsafeChars(u.Path) || hasUnsafeChars(u.RawQuery) {
		return "/"
	}

	decoded, err := url.PathUnescape(u.Path)
	if err != nil {
		return "/"
	}
	if decoded == "" || decoded[0] != '/' || strings.HasPrefix(decoded, "//") {
		return "/"
	}
	if hasUnsafeChars(decoded) {
		return "/"
	}
	cleaned := path.Clean(decoded)
	if isLoginOrLogoutPath(decoded) || isLoginOrLogoutPath(cleaned) {
		return "/"
	}

	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

func isLoginOrLogoutPath(p string) bool {
	return p == "/login" || p == "/logout"
}

func hasUnsafeChars(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r == '\\' || r == unicode.ReplacementChar || (r < 0x20 || r == 0x7f)
	})
}
