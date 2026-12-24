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

Filled in the next commit. Each row is: weaken the control, run the named test, confirm it fails, restore the control.

| Control | Test that failed when removed | New regression test? |
|---|---|---|
| _(pending)_ | | |
