# Control-removal and pre-review command results

Implementing-agent notes for issue #11 / spec v4 §17. No secrets, tokens, DSNs, or cookie values are recorded here.

Environment used for these commands (not secrets): PostgreSQL 16 and Redis 7 on localhost. `LITEFRAME_POSTGRES_DSN` and `LITEFRAME_REDIS_URL` were set so store integration tests ran instead of skipping.

## Command results (commit 1)

| Command | Result |
|---|---|
| `go build ./...` | pass (exit 0) |
| `go vet ./...` | pass (exit 0) |
| `go test -race ./...` | pass (exit 0). Packages: `auth`, `auth/postgres`, `auth/redis`, `example`. `auth/storetest` has no test files. |
| `govulncheck ./...` | pass (exit 0). Scanner govulncheck v1.11.0. Output: `No vulnerabilities found.` DB: https://vuln.go.dev (updated 2026-12-16). |
| `go test ./auth -fuzz=FuzzValidate -fuzztime=30s` | pass (exit 0). ~30s, 821649 execs. |
| `go test ./auth -fuzz=FuzzSafeNext -fuzztime=30s` | pass (exit 0). ~30s, 839942 execs. |
| `go test ./auth -fuzz=FuzzProof -fuzztime=30s` | pass (exit 0). DBSC proof fuzz target. ~30s, 994572 execs. |

### Postgres and Redis tests

Both packages ran against local servers (env set). None of the skip-if-unset paths fired.

- `go test ./auth/postgres -count=1 -v`: all tests PASS, including `TestCreateCheckRevoke`, `TestCheckTimeoutsLastSeenDisabled/idle_timeout`, `TestStoreContract` (and nested `account_mismatch`, `idle_timeout`), `TestCompareRotationPendingPromoteRace`, `TestConsumeChallengeRace`, `TestBindDeviceRefusesReplace`, `TestCheckFailClosed`. No SKIP.
- `go test ./auth/redis -count=1 -v`: all tests PASS, including the same contract, timeout, race, bind-device, and fail-closed cases. No SKIP.

`govulncheck` was run with Go 1.27.5 (same version as `go.mod` / CI). A system `go` 1.22 plus module-cache toolchain made an earlier `govulncheck` invocation fail to load packages; that was a local toolchain layout issue, not an application finding. Re-running with a 1.27.5 GOROOT produced `No vulnerabilities found.`

## Control-removal table (commit 2)

Each control was temporarily weakened in a working tree, the named test was run, at least one failure was observed, then the control was restored. Production files match develop except the new regression tests listed below. No control is left disabled.

| Control | Test that failed when removed | New regression test? |
|---|---|---|
| Signature error ignored | `TestValidateRejects` (altered payload / wrong key) | no |
| HS256 allowlist | `TestValidateRejects` (HS512 with correct key, alg none) | no |
| `typ` check | `TestValidateRejects` (typ JWT / missing / other session type) | no |
| Size limit 4096 | `TestValidateRejectsOversizedSignedToken` | **yes** — garbage 4097-byte strings still fail parse, so a signed compact JWT longer than 4096 bytes was added |
| Empty-claim checks | `TestValidateRejects` (empty aud/sub/sid/rid, missing iat) | no |
| Session record check | `TestRequireLoginRequiresLiveSessionRecord` | **yes** — `Store.Check` overlaps with `CompareRotation` on missing records; new stub store makes Check fail while rotation would accept |
| Account match | `TestMemoryStoreContract/mismatch_timeouts_disabled/account_mismatch` | no |
| Idle timeout | `TestMemoryStoreContract/mismatch_timeouts_disabled/idle_timeout` | no |
| Fail-closed 503 | `TestRequireLoginStoreErrorFailClosed` | no |
| Cross-origin protection | `TestProtectRejectsCrossSitePOST` | no |
| Duplicate-cookie check | `TestReadSessionCookie` (two session cookies); `TestRequireLoginDuplicateCookiesUnauthenticated` covers RequireLogin | no (middleware test added in review) |
| Safe `next` | `TestSafeNextRejected` | no |
| Clearing cookies only when one was sent | `TestRequireLoginNoCookieDoesNotClear` | no |
| Clock leeway | `TestValidateAcceptsIatFiveSecondsInFuture` | no |
| Rotation reuse detection | `TestCompareRotationUnknownRIDRevokes` | no |
| Re-sending the same pending ID | `TestCompareRotationIssuesPendingOnceAtTenMinutes` | no |
| Recent sign-in check | `TestRequireRecentAuthRefusesRotatedElevenMinuteSession` | no |
| Re-authentication as the same user | `TestReauthOtherUserPasswordDoesNotSatisfy` | no |
| Account rate limit | `TestLoginAccountRateLimit` | no |
| OAuth `state` | `TestOAuthCallbackFailureTable` (wrong state) | no |
| Browser-bound flow cookie | `TestOAuthCallbackFailureTable` (different browser missing cookie) | no |
| Single-use flow | `TestMemoryFlowStoreTakeIsSingleUse` | **yes** — callback replay also fails at code exchange, so Take-twice on the flow store was added |
| Nonce | `TestOAuthCallbackFailureTable` (wrong nonce / missing nonce) | no |
| PKCE | `TestOAuthStartSetsFlowCookieAndRedirects` | no |
| Lookup by `iss` and `sub` | `TestFindUsesIssuerAndSubjectOnly` | no |
| Device-binding requirement | `TestRequireLoginBoundSessionNeedsCookieAfterGrace` | no |
| Challenge single use | `TestConsumeChallengeReplayFails` | no |
| Refusal to replace a key | `TestDBSCRegisterSecondKeyUnauthorized` | no |
| Tenant scope in one representative query | `TestTenantStoreIsolation` (`example` package) | no |
| Content Security Policy header | `TestSecurityHeadersExactValues` | no |
| `historyCacheSize: 0` | `TestHTMXConfigMetaJSON` | no |

New tests (stay in the tree):

- `auth/token_test.go` — `TestValidateRejectsOversizedSignedToken`
- `auth/middleware_test.go` — `TestRequireLoginRequiresLiveSessionRecord`
- `auth/oauth_test.go` — `TestMemoryFlowStoreTakeIsSingleUse`
