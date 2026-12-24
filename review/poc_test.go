package review

import "testing"

// Independent-reviewer PoC tests live in this package.
//
// Default `go test ./review` only compiles this file (and untagged helpers).
// The attack suite is behind the `review` build tag so `go test ./...` in CI
// stays green while findings remain unfixed:
//
//	LITEFRAME_POSTGRES_DSN=... LITEFRAME_REDIS_URL=... go test -tags review -count=1 -timeout 120s ./review
//
// Tests named TestAttempt_* expect the spec behavior (they pass when the
// attack is blocked). Tests named TestFinding_* fail on this tree to
// demonstrate a requirement that is not met. See REPORT.md.
func TestReviewPoCSuite(t *testing.T) {
	t.Log("PoC suite: go test -tags review ./review (see REPORT.md)")
}
