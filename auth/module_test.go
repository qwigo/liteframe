package auth

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func moduleRootGoMod(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "go.mod"))
}

func TestModuleMetadata(t *testing.T) {
	text := readGoMod(t)
	mod, goVer, toolchain := parseGoModHeader(text)
	if mod != "github.com/qwigo/liteframe" {
		t.Fatalf("module path: want github.com/qwigo/liteframe, got %q", mod)
	}
	if !goVersionAtLeast(goVer, 1, 27, 5) {
		t.Fatalf("go version must be 1.27.5 or later on 1.27 (never below 1.27.5); go.mod has %q", goVer)
	}
	if toolchain != "" && toolchain != "go1.27.5" {
		t.Fatalf("toolchain, if present, must be go1.27.5; go.mod has %q", toolchain)
	}
}

func TestGoRuntimeVersion(t *testing.T) {
	v := runtime.Version()
	got, ok := strings.CutPrefix(v, "go")
	if !ok {
		t.Fatalf("runtime.Version() %q is not a goX.Y.Z string", v)
	}
	if !goVersionAtLeast(got, 1, 27, 5) {
		t.Fatalf("running toolchain must be Go 1.27.5 or later; got %s", v)
	}
}

func TestGoVersionFloor(t *testing.T) {
	cases := []struct {
		name    string
		version string
		ok      bool
	}{
		{name: "1.27.5", version: "1.27.5", ok: true},
		{name: "1.27.6", version: "1.27.6", ok: true},
		{name: "1.28.0", version: "1.28.0", ok: true},
		{name: "1.27.4", version: "1.27.4", ok: false},
		{name: "1.27", version: "1.27", ok: false},
		{name: "1.26.12", version: "1.26.12", ok: false},
		{name: "1.26", version: "1.26", ok: false},
		{name: "empty", version: "", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := goVersionAtLeast(tc.version, 1, 27, 5); got != tc.ok {
				t.Fatalf("goVersionAtLeast(%q, 1.27.5) = %v, want %v", tc.version, got, tc.ok)
			}
		})
	}
}

func TestModuleVersionFloor(t *testing.T) {
	cases := []struct {
		got string
		min string
		ok  bool
	}{
		{got: "v5.4.0", min: "v5.4.0", ok: true},
		{got: "v5.4.1", min: "v5.4.0", ok: true},
		{got: "v5.3.0", min: "v5.4.0", ok: false},
		{got: "v3.22.0", min: "v3.22.0", ok: true},
		{got: "v3.21.0", min: "v3.22.0", ok: false},
		{got: "v0.38.0", min: "v0.38.0", ok: true},
		{got: "v0.37.0", min: "v0.38.0", ok: false},
		{got: "v9.24.1", min: "v9.24.1", ok: true},
		{got: "v9.24.0", min: "v9.24.1", ok: false},
		{got: "v9.25.0", min: "v9.24.1", ok: true},
	}
	for _, tc := range cases {
		t.Run(tc.got+"_vs_"+tc.min, func(t *testing.T) {
			if got := moduleVersionAtLeast(tc.got, tc.min); got != tc.ok {
				t.Fatalf("moduleVersionAtLeast(%s, %s) = %v, want %v", tc.got, tc.min, got, tc.ok)
			}
		})
	}
}

func TestParseRequiresIgnoresIndirectAndFlagsExtras(t *testing.T) {
	text := `
module github.com/qwigo/liteframe

go 1.27.5

require (
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/coreos/go-oidc/v3 v3.22.0
	golang.org/x/oauth2 v0.38.0
	github.com/stretchr/testify v1.10.0
)

require github.com/go-jose/go-jose/v4 v4.1.8 // indirect
`
	direct := directRequires(parseRequires(text))
	if _, ok := direct["github.com/stretchr/testify"]; !ok {
		t.Fatal("expected testify to be parsed as a direct require")
	}
	if _, ok := direct["github.com/go-jose/go-jose/v4"]; ok {
		t.Fatal("indirect go-jose must not be treated as a direct require")
	}
}

func TestAllowedDependencies(t *testing.T) {
	direct := directRequires(parseRequires(readGoMod(t)))
	floors := []struct {
		path string
		min  string
	}{
		{path: "github.com/golang-jwt/jwt/v5", min: "v5.4.0"},
		{path: "github.com/coreos/go-oidc/v3", min: "v3.22.0"},
		{path: "golang.org/x/oauth2", min: "v0.38.0"},
		{path: "github.com/jackc/pgx/v5", min: "v5.13.0"},
		{path: "github.com/redis/go-redis/v9", min: "v9.24.1"},
	}
	allowed := make(map[string]string, len(floors))
	for _, floor := range floors {
		allowed[floor.path] = floor.min
		t.Run(floor.path, func(t *testing.T) {
			got, ok := direct[floor.path]
			if !ok {
				t.Fatalf("go.mod must require %s at %s or later", floor.path, floor.min)
			}
			if !moduleVersionAtLeast(got, floor.min) {
				t.Fatalf("%s version must be %s or later; go.mod has %s", floor.path, floor.min, got)
			}
		})
	}
	t.Run("no extra direct requires", func(t *testing.T) {
		for path := range direct {
			if _, ok := allowed[path]; !ok {
				t.Errorf("unexpected direct require %s (only jwt/v5, go-oidc/v3, x/oauth2, pgx/v5, and go-redis/v9 are allowed)", path)
			}
		}
	})
	t.Run("rueidis is not a direct require", func(t *testing.T) {
		if _, ok := direct["github.com/redis/rueidis"]; ok {
			t.Fatal("github.com/redis/rueidis must not be a direct require; go-redis/v9 is the chosen Redis client")
		}
	})
}

func readGoMod(t *testing.T) string {
	t.Helper()
	path := moduleRootGoMod(t)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			t.Fatalf("go.mod is absent at %s (required: module github.com/qwigo/liteframe and go 1.27.5)", path)
		}
		t.Fatalf("cannot read go.mod at %s: %v", path, err)
	}
	return string(data)
}

func parseGoModHeader(text string) (module, goVersion, toolchain string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "module":
			if module == "" {
				module = fields[1]
			}
		case "go":
			if goVersion == "" {
				goVersion = fields[1]
			}
		case "toolchain":
			if toolchain == "" {
				toolchain = fields[1]
			}
		}
	}
	return module, goVersion, toolchain
}

type goModRequire struct {
	path     string
	version  string
	indirect bool
}

func parseRequires(text string) []goModRequire {
	var out []goModRequire
	inBlock := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		indirect := strings.Contains(line, "// indirect")
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "require (") || line == "require (" {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		fields := strings.Fields(line)
		if !inBlock && len(fields) >= 3 && fields[0] == "require" {
			out = append(out, goModRequire{path: fields[1], version: fields[2], indirect: indirect})
			continue
		}
		if inBlock && len(fields) >= 2 {
			out = append(out, goModRequire{path: fields[0], version: fields[1], indirect: indirect})
		}
	}
	return out
}

func directRequires(reqs []goModRequire) map[string]string {
	out := make(map[string]string)
	for _, req := range reqs {
		if req.indirect {
			continue
		}
		out[req.path] = req.version
	}
	return out
}

func moduleVersionAtLeast(got, min string) bool {
	gMaj, gMin, gPatch, gOK := parseDottedVersion(got)
	mMaj, mMin, mPatch, mOK := parseDottedVersion(min)
	if !gOK || !mOK {
		return false
	}
	if gMaj != mMaj {
		return gMaj > mMaj
	}
	if gMin != mMin {
		return gMin > mMin
	}
	return gPatch >= mPatch
}

func goVersionAtLeast(version string, minMajor, minMinor, minPatch int) bool {
	major, minor, patch, ok := parseDottedVersion(version)
	if !ok {
		return false
	}
	if major != minMajor {
		return major > minMajor
	}
	if minor != minMinor {
		return minor > minMinor
	}
	return patch >= minPatch
}

func parseDottedVersion(version string) (major, minor, patch int, ok bool) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if version == "" {
		return 0, 0, 0, false
	}
	parts := strings.Split(version, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return 0, 0, 0, false
	}
	minor, err = strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return 0, 0, 0, false
	}
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return 0, 0, 0, false
		}
	}
	return major, minor, patch, true
}
