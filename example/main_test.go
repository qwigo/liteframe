package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestExampleSourceHasNoSecrets(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if strings.Contains(src, "-----BEGIN") {
		t.Fatal("example source contains PEM material")
	}
	// Standard base64 of 32 bytes is 44 characters, typically with padding.
	keyLit := regexp.MustCompile(`["'][A-Za-z0-9+/]{43,}={0,2}["']`)
	if keyLit.MatchString(src) {
		t.Fatal("example source contains a 32-byte base64 literal")
	}
	if strings.Contains(src, "GOCSPX-") {
		t.Fatal("example source contains a Google client secret prefix")
	}
	if strings.Contains(src, "postgres://") {
		t.Fatal("example source contains a Postgres URL")
	}
	if strings.Contains(src, "redis://") {
		t.Fatal("example source contains a Redis URL")
	}
}

func TestReadmeHostCSPDuties(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"SecurityHeaders",
		"HTMXConfigMeta",
		"html/template",
		"template.HTML",
		"@alpinejs/csp",
		"Alpine.data",
		".htmx-indicator",
		"chromedp",
		"AccountScope",
		"404",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("README.md missing %q", want)
		}
	}
}

func TestReadmeDocumentsPostgresStore(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"LITEFRAME_POSTGRES_DSN",
		"LITEFRAME_REDIS_URL",
		"MemoryStore",
		"auth/postgres",
		"auth/redis",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("README.md missing %q", want)
		}
	}
	if strings.Contains(src, "postgres://") {
		t.Fatal("README.md must not contain a Postgres URL")
	}
	if strings.Contains(src, "redis://") {
		t.Fatal("README.md must not contain a Redis URL")
	}
}

func TestExampleAndReadmeHaveNoOAuthSecretValues(t *testing.T) {
	files := []string{"main.go", filepath.Join("..", "README.md")}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		src := string(data)
		if strings.Contains(src, "GOCSPX-") {
			t.Fatalf("%s contains GOCSPX- secret material", path)
		}
	}
}

func TestExampleDocumentsEnvVars(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, name := range []string{
		"LITEFRAME_ISSUER",
		"LITEFRAME_ACTIVE_KID",
		"LITEFRAME_SESSION_KEYS",
		"LITEFRAME_POSTGRES_DSN",
		"LITEFRAME_REDIS_URL",
		"LITEFRAME_DBSC",
		"DBSCRegisterHandler",
		"DBSCRefreshHandler",
		"MemoryStore",
		"single-process",
		"Protect",
		"SecurityHeaders",
		"OriginConfig",
		"RequireLogin",
		"RequireRecentAuth",
		"ReauthHandler",
		"LoginHandler",
		"LogoutHandler",
		"ClaimsFromContext",
		"ListSessions",
		"PasswordVerifier",
		"LITEFRAME_GOOGLE_CLIENT_ID",
		"LITEFRAME_GOOGLE_CLIENT_SECRET",
		"LITEFRAME_MICROSOFT_CLIENT_ID",
		"LITEFRAME_MICROSOFT_CLIENT_SECRET",
		"LITEFRAME_MICROSOFT_TENANT_ID",
		"LITEFRAME_PUBLIC_BASE",
		"hx-boost",
		"StartHandler",
		"CallbackHandler",
		"LinkHandler",
		"NewMemoryIdentity",
		"NewTenantStore",
		"mountDocs",
		"AccountScope",
	} {
		if !strings.Contains(src, name) {
			t.Fatalf("example source missing %q", name)
		}
	}
}

func TestExampleBuild(t *testing.T) {
	out := filepath.Join(t.TempDir(), "liteframe-example")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = "."
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
}
