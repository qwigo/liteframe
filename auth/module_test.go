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
	path := moduleRootGoMod(t)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			t.Fatalf("go.mod is absent at %s (required: module github.com/qwigo/liteframe and go 1.27.5)", path)
		}
		t.Fatalf("cannot read go.mod at %s: %v", path, err)
	}

	mod, goVer := parseGoModHeader(string(data))
	if mod != "github.com/qwigo/liteframe" {
		t.Fatalf("module path: want github.com/qwigo/liteframe, got %q", mod)
	}
	if !goVersionAtLeast(goVer, 1, 27, 5) {
		t.Fatalf("go version must be 1.27.5 or later on 1.27 (never below 1.27.5); go.mod has %q", goVer)
	}
}

func parseGoModHeader(text string) (module, goVersion string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\r"))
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
		}
	}
	return module, goVersion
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
