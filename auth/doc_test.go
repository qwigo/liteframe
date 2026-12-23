package auth

import (
	"os"
	"strings"
	"testing"
)

func TestPackageCommentRemainingCapabilities(t *testing.T) {
	data, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"malware on the user's device",
		"stolen cookie",
		"device binding",
		"does not claim to be secure",
		"SecurityHeaders",
		"html/template",
		"template.HTML",
		"AccountScope",
		"chromedp",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("doc.go missing %q", want)
		}
	}
}
