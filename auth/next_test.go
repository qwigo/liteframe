package auth

import (
	"strconv"
	"strings"
	"testing"
)

func TestSafeNextAccepted(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"/", "/"},
		{"/a?b=1", "/a?b=1"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			if got := SafeNext(tc.in); got != tc.want {
				t.Fatalf("SafeNext(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSafeNextRejected(t *testing.T) {
	rejected := []string{
		"//evil.com",
		`/\evil.com`,
		"/%5cevil.com",
		"/%2fevil.com",
		"/\t/evil.com",
		"//\tevil.com",
		"/\r\n/",
		"/foo\r\nLocation: https://evil.com",
		"https://evil.com",
		"javascript:alert(1)",
		"evil.com",
		"/login",
		"/logout",
		"/reauth",
		"/" + strings.Repeat("a", 2999),
		"",
		"/foo\\bar",
		"/foo\x00bar",
		"/foo\nbar",
		strings.Repeat("x", 2049),
		"missing-leading-slash",
		"/login/../login",
		"/foo/../logout",
	}
	for _, in := range rejected {
		t.Run(inLabel(in), func(t *testing.T) {
			if got := SafeNext(in); got != "/" {
				t.Fatalf("SafeNext(%q) = %q, want /", in, got)
			}
		})
	}
}

func inLabel(s string) string {
	if s == "" {
		return "empty"
	}
	if len(s) > 64 {
		return "len=" + strconv.Itoa(len(s))
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", "\\n"), "\r", "\\r")
}
