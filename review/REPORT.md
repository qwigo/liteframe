# Independent review report — JWT cookie auth (issue #11)

This report is commit 4 of `.ai-workspace/plans/11.md`. Spec v4 is **not** in this repository. Requirements were reconstructed from `.ai-workspace/plans/1.md`–`13.md`, `review/BRIEF.md`, and the production `auth/` source. Existing `auth/*_test.go` files, comments, and PR descriptions were not treated as proof.

Reviewed tree: `cursor/jwt-auth-independent-review-6595` at `5470733c3143e188125c23765e6de665b7fe354e` plus this `review/` commit. Production `auth/` and `example/` were not modified.

This report does not claim the code is secure, audited, or ready for production.

PoC suite (Postgres + Redis env set):

```
LITEFRAME_POSTGRES_DSN=… LITEFRAME_REDIS_URL=…
go test -tags review -count=1 -timeout 180s ./review
```

`TestAttempt_*` tests pass when the listed attack is blocked. `TestFinding_*` tests **fail** on this tree to demonstrate a requirement that is not met. Default `go test ./review` (no tag) stays green so CI is not blocked by unfixed findings.

---

## How to run

Local servers used for this review: PostgreSQL 16.16, Redis 7.0.15. Env names only (no connection strings in this file): `LITEFRAME_POSTGRES_DSN`, `LITEFRAME_REDIS_URL`.

```
go test -tags review -count=1 -timeout 180s ./review
```

---

## Requirement checklist

Status is **Met**, **Not met**, or **Could not verify**. Citations are `file:line` in the reviewed tree.

### Token validation (plans 2–3)

| Requirement | Status | Where |
|---|---|---|
| HS256 only (`jwt.WithValidMethods`) | Met | `auth/token.go:72` |
| Header `typ` must equal expected type (`session+jwt` / `session-bound+jwt`) | Met | `auth/token.go:103–113` |
| Header size exactly alg + typ + kid (rejects `crit`) | Met | `auth/token.go:103–105` |
| Compact JWT cap 4096 bytes | Met | `auth/token.go:17`, `auth/token.go:64–66` |
| Empty `aud`/`sub`/`sid`/`rid` rejected | Met | `auth/token.go:83–85`, `auth/token.go:121–125` |
| Missing `iat` rejected | Met | `auth/token.go:132–134` |
| Issuer must match config | Met | `auth/token.go:75` |
| Clock leeway 30s | Met | `auth/token.go:18`, `auth/token.go:77` |
| Unknown / path `kid` rejected | Met | `auth/token.go:94–98` |
| Signing keys ≥32 bytes, ≥16 distinct, no default key | Met | `auth/config.go:79–132`, `auth/config.go:135–147` |
| `alg none` / wrong key / altered payload → `ErrInvalidToken`, nil claims | Met | `auth/token.go:63–86`; PoC `TestAttempt_ForgeAndAlterToken` |
| Session JWT cannot be used as bound type (and reverse) | Met | `auth/token.go:110–113`; PoC `TestAttempt_UseSessionTokenAsBoundType` |
| Validate errors wrap `ErrInvalidToken` without echoing the token | Met | `auth/errors.go:47–52`; PoC checks error string |

### Session lifetime, logout, store (plans 4, 5, 12, 13)

| Requirement | Status | Where |
|---|---|---|
| Session ID hashed at rest (SHA-256); plaintext not stored | Met | `auth/memory.go:65–77`, `auth/postgres/schema.sql:1–11`, `auth/redis/store.go` session keys |
| `Store.Check` requires account + user match | Met | `auth/postgres/store.go:214–219`; Memory/Redis equivalents |
| Idle timeout default 1h; absolute 12h (cap 24h) | Met | `auth/config.go:12–14`, `auth/config.go:83–110` |
| Store errors fail closed 503 and **do not** clear cookies | Met | `auth/middleware.go:59–74`; PoC `TestAttempt_FailClosedDoesNotClearCookie` |
| POST logout revokes when a single valid session cookie is present | Met | `auth/login.go:195–228`; PoC `TestAttempt_SessionAfterLogoutTimeoutAndRevokeAll` |
| GET logout does not revoke | Met | `auth/login.go:197–200` |
| Duplicate session cookies → unauthenticated (`RequireLogin`) | Met | `auth/middleware.go:129–133`; PoC `TestAttempt_DuplicateSessionCookieUnauthenticated` |
| Duplicate session cookies on **logout** still revoke | **Not met** | `auth/login.go:210` (`len(cookies) == 1` only); finding H-logout → Medium F3 |
| `RevokeAllForUser` isolates tenants (Postgres columns) | Met | PoC `TestAttempt_PostgresNoColonCollision` |
| `RevokeAllForUser` isolates tenants (Redis index) | **Not met** | `auth/redis/store.go:546–548`; finding F1 |
| Cookies: `__Host-session`, Secure, HttpOnly, Path=/, no Domain | Met | `auth/cookie.go:8–49` |
| Password login SameSite=Strict; OAuth callback Lax | Met | `auth/login.go:182`, `auth/oauth.go:418` |

### Rotation (plan 5)

| Requirement | Status | Where |
|---|---|---|
| Pending rid issued at 10 minutes, same pending id re-sent | Met | `auth/rotation.go:5–12`; middleware `auth/middleware.go:76–81`; PoC `TestAttempt_RotationReuseAndPendingResend` |
| Previous rid valid 60s after promote | Met | `auth/rotation.go:8–11` |
| Unknown rid → reuse, session revoked | Met | `auth/middleware.go:116–123`; PoC reuse after 61s |
| Pending token keeps original `exp` | Met | `auth/middleware.go:88–95` |
| Rotation does not refresh last full sign-in | Met | `auth/reauth.go:17–18` (LastFullSignIn only set on Create) |

### Cross-origin protection and `next` (plans 5, 9)

| Requirement | Status | Where |
|---|---|---|
| `Protect` uses `http.NewCrossOriginProtection` | Met | `auth/origin.go:44–51` |
| No `AddInsecureBypassPattern` | Met | `auth/origin.go` (absent); PoC scans file |
| Invalid trusted origin fails construction | Met | `auth/origin.go:47–49` |
| Cross-site POST rejected; same-origin POST allowed | Met | PoC `TestAttempt_CrossOriginProtection` |
| Cross-site GET not blocked by COP (handler owns mutations) | Met | PoC GET `/logout` not 403 |
| `SafeNext` rejects off-site, protocol-relative, auth paths, oversize | Met | `auth/next.go:14–61`; PoC `TestAttempt_SafeNextOffSite` |
| Login `next=` off-site redirects to `/` | Met | `auth/login.go:183`; PoC |

### OAuth (plan 8)

| Requirement | Status | Where |
|---|---|---|
| PKCE S256 | Met | `auth/oauth.go:283`, `auth/oauth.go:308–310`, `auth/oauth.go:376` |
| Random `state` compared on callback | Met | `auth/oauth.go:281`, `auth/oauth.go:361–364` |
| Browser-bound `__Host-oauth-tx`; missing cookie fails | Met | `auth/oauth.go:319`, `auth/oauth.go:343–347`; PoC `TestAttempt_OAuthAnotherBrowserAndState` |
| Flow `Take` is single-use | Met | `auth/oauth_flow.go:71–88`, `auth/oauth.go:348` |
| Nonce required and matched | Met | `auth/oauth.go:282`, `auth/oauth.go:397–400` |
| Identity lookup by `iss` + `sub` only (email ignored) | Met | `auth/oauth.go:416`; PoC `TestAttempt_OAuthEmailLookalikeDoesNotSignIn`, `TestAttempt_IdentityIsIssuerAndSubjectOnly` |
| Microsoft `common` / `organizations` / `consumers` rejected | Met | `auth/oauth.go:204–216`; PoC `TestAttempt_MicrosoftRejectsCommonTenants` |
| Access/refresh tokens not stored | Met | `auth/oauth.go:386` comment + no store of `tok` |
| Invitation `Consume` bound to this browser flow | **Not met** (shipped memory store) | `auth/identity.go:150`; finding F4 |
| OAuth start/callback are GET and mutate server state | Met as specified (called out as gap) | `auth/oauth.go:255–326`; see Gaps |

### Device binding / DBSC (plan 10)

| Requirement | Status | Where |
|---|---|---|
| Bound cookie required after 30s grace | Met | `auth/cookie.go:18`, `auth/middleware.go:146–165`; PoC `TestAttempt_DeviceBindingEnforcedAfterGrace` |
| Missing bound cookie does not clear/revoke session | Met | PoC |
| `Secure-Session-Skipped` ignored for access | Met | `auth/dbsc.go:17–18`; PoC |
| Session JWT rejected as bound cookie | Met | `auth/middleware.go:158–160` |
| BindDevice refuses key replace | Met | PoC `TestAttempt_DeviceKeyCannotBeReplaced` |
| Challenge single-use | Met | PoC ConsumeChallenge replay |
| Register/refresh POST-only | Met | `auth/dbsc.go:111–114`; PoC `TestAttempt_DBSCRegisterIsPOSTOnly` |
| Proof ES256 only | Met | `auth/dbsc_proof.go:62`, `auth/dbsc_proof.go:89` |

Real Chrome / live DBSC: **Could not verify**.

### Tenant scoping (plan 9)

| Requirement | Status | Where |
|---|---|---|
| `AccountScope` field unexported | Met | `auth/tenant.go:8–10`; PoC `TestAttempt_AccountScopeUnexported` |
| Mint only via `ScopeFromClaims` / `ScopeFromContext` | Met | `auth/tenant.go:19–33` |
| Host-style lookup keyed by scope does not leak | Met | PoC `TestAttempt_TenantLookupUsesScope` |
| Postgres RLS enabled in library schema | **Not met** (documented host duty) | `auth/postgres/schema.sql:5–8`; finding F9 Low |
| Redis user index does not collide across tenants | **Not met** | finding F1 |

### Rate limits (plan 6)

| Requirement | Status | Where |
|---|---|---|
| Sequential account lockout 10 / 15 min | Met | `auth/ratelimit.go:10–19`; PoC `TestAttempt_AccountRateLimitSequential` |
| IP /64 key; X-Forwarded-For ignored without TrustedProxies | Met | `auth/ratelimit.go:157–188`; PoC `TestAttempt_XFFIgnoredWithoutTrustedProxy` |
| 429 includes `Retry-After` | Met | `auth/login.go:238–245` |
| Concurrent failures cannot exceed the account cap | **Not met** | `auth/login.go:79–94`; finding F2 |
| Email normalization sufficient to share the account bucket | **Not met** (plus-aliases) | `auth/ratelimit.go:153–155`; finding F5 |
| Shared limiter across processes | **Not met** | `auth/ratelimit.go:33–36` (in-process only); no Redis/Postgres limiter; finding F7 |
| Nil `Limiter` fails closed | **Not met** | `auth/login.go:111–116` allows every attempt; finding F6 |

### Recent sign-in (plan 7)

| Requirement | Status | Where |
|---|---|---|
| Default 10-minute last full sign-in | Met | `auth/reauth.go:10–12`, `auth/reauth.go:22–43` |
| Rotation does not satisfy recent-auth | Met | PoC `TestAttempt_RecentAuthAfterRotation` (11 min → 302 `/reauth`) |
| Reauth password must match the session user | Met | `auth/reauth.go:113–119`; PoC `TestAttempt_ReauthOtherUserPassword` |
| Cookie not cleared on recent-auth failure | Met | `auth/middleware.go:172–173` |
| OAuth provider reauth requires `auth_time` | Met | `auth/oauth.go:477–490` |

### CSP / HTMX (plan 9)

| Requirement | Status | Where |
|---|---|---|
| Exact CSP string, no `unsafe-inline` / `unsafe-eval` | Met | `auth/headers.go:8`; PoC `TestAttempt_CSPHeaderExact` |
| `X-Content-Type-Options: nosniff` | Met | `auth/headers.go:16` |
| `historyCacheSize: 0` | Met | `auth/headers.go:25` |
| CSP cannot be overwritten by a later handler | **Not met** | `auth/headers.go:12–21`; finding F8 |

### Logging / secrets

| Requirement | Status | Where |
|---|---|---|
| Security events log event, account, user, addr, UA — not tokens/sids | Met (in library Event API) | `auth/events.go:37–45` |
| Logout incomplete log has no session id | Met | `auth/login.go:208`, `auth/login.go:215` |
| OAuth callback logs a reason string, not codes/tokens | Met | `auth/oauth.go:460–463` |
| Validate error does not include the compact JWT | Met | PoC `TestAttempt_ForgeAndAlterToken` |

A host `Logf` / `slog` handler could still print request dumps; that is outside this package. **Could not verify** every host logger.

---

## Appendix attacks (brief task 2)

| Attack | Result | Evidence |
|---|---|---|
| Forge / alter token | Blocked | `TestAttempt_ForgeAndAlterToken` |
| Use one token type as another | Blocked | `TestAttempt_UseSessionTokenAsBoundType` |
| Session after logout / RevokeAll / idle timeout | Blocked | `TestAttempt_SessionAfterLogoutTimeoutAndRevokeAll` |
| GET logout mutation | Blocked | same test, 405, session live |
| Defeat rotation (copied cookie never detected) | Blocked (after 60s overlap) | `TestAttempt_RotationReuseAndPendingResend` |
| False-positive rotation sign-out (re-send pending) | Blocked | same test, pending rid stable |
| Bypass COP | Blocked for cross-site POST | `TestAttempt_CrossOriginProtection` |
| Off-site `next` | Blocked | `TestAttempt_SafeNextOffSite` |
| OAuth from another browser | Blocked | `TestAttempt_OAuthAnotherBrowserAndState` |
| Email lookalike sign-in | Blocked | `TestAttempt_OAuthEmailLookalikeDoesNotSignIn` |
| Replace / skip device key | Blocked | `TestAttempt_DeviceBindingEnforcedAfterGrace`, `TestAttempt_DeviceKeyCannotBeReplaced` |
| Other tenant data via `AccountScope` | Blocked at type + example pattern | `TestAttempt_AccountScopeUnexported` |
| Other tenant sessions via Redis index | **Not blocked** | `TestFinding_RedisUserKeyColonCollision` |
| Avoid rate limits (sequential) | Blocked | `TestAttempt_AccountRateLimitSequential` |
| Avoid rate limits (burst / aliases) | **Not blocked** | `TestFinding_ConcurrentFailuresBypassAccountLimit`, `TestFinding_EmailAliasBypassesAccountBucket` |
| Script despite CSP (header value) | Header set as specified | `TestAttempt_CSPHeaderExact` |
| Script despite CSP (handler overwrite) | **Not blocked** | `TestFinding_HandlerCanOverwriteCSP` |
| Skip recent-auth | Blocked at 11 minutes | `TestAttempt_RecentAuthAfterRotation` |

---

## Findings

### F1 — High — Redis `userKey` colon collision

- **File:** `auth/redis/store.go:546–548` (used from `RevokeAllForUser` at `auth/redis/store.go:293`)
- **Requirement:** tenant/user session indexes must not alias.
- **Attack:** `userKey` is `prefix:user:` + accountID + `:` + userID. `RevokeAllForUser("a:b", "c")` deletes the same Redis set as `RevokeAllForUser("a", "b:c")`. A password-change / sign-out-all for one principal revokes the other.
- **Repro:** `TestFinding_RedisUserKeyColonCollision` (needs `LITEFRAME_REDIS_URL`). Postgres does not collide (`TestAttempt_PostgresNoColonCollision`).
- **Notes:** Any account or user id containing `:` is enough. The library accepts arbitrary strings.

### F2 — High — concurrent failures exceed the account rate limit

- **File:** `auth/login.go:79–94` (`Allow` then `verifyPassword` then `Record`); `auth/ratelimit.go:70–91`
- **Requirement:** 10 failed password checks per normalized email per 15 minutes.
- **Attack:** Parallel POST `/login` with a wrong password. Many goroutines pass `Allow` while the in-window count is still under 10, then all hash. Observed in this review: **13 HTTP 401** and 27 HTTP 429 out of 40 concurrent posts (`MaxPasswordHash=64` so the hash semaphore does not serialize the window). The default semaphore (`DefaultMaxPasswordHash=4` at `auth/ratelimit.go:22`) still allows extra hashes; they merely queue.
- **Repro:** `TestFinding_ConcurrentFailuresBypassAccountLimit`

### F3 — Medium — logout skips revoke when two session cookies are sent

- **File:** `auth/login.go:210`
- **Requirement:** duplicate cookies are unauthenticated; logout should not leave a live server session when a valid JWT was presented.
- **Attack:** POST `/logout` with two `__Host-session` cookies. `RequireLogin` treats that as logged out, but `serveLogout` only revokes when `len(cookies) == 1`. The store record stays live; a client that still has a single copy of the JWT remains signed in.
- **Repro:** `TestFinding_LogoutSkipsRevokeOnDuplicateCookies`
- **Notes:** `__Host-` cookies are hard to double from a foreign site. The gap is still a control mismatch with `ReadSessionCookie` / `RequireLogin`.

### F4 — Medium — `MemoryInvitationStore` invitation is a bearer token when `FlowID` is empty

- **File:** `auth/identity.go:150` (`if inv.FlowID != "" && inv.FlowID != browserFlowID`)
- **Requirement:** invitation `Consume` is bound to the browser OAuth flow (`InvitationStore` comment at `auth/oauth.go:68–70`).
- **Attack:** `Issue(..., "")` then `Consume(token, "some-other-browser-flow")` succeeds. Callback does pass `txID` (`auth/oauth.go:432`), but the shipped store ignores it unless the host set `FlowID`. `example/main.go:194` uses this store.
- **Repro:** `TestFinding_InvitationNotBoundToOAuthTx`

### F5 — Low — plus-alias emails bypass the account bucket

- **File:** `auth/ratelimit.go:153–155`
- **Requirement:** lockout keyed by **normalized** email (`auth/ratelimit.go:11–12`).
- **Attack:** `user+0@…`, `user+1@…`, … each get 10 hashes. `normalizeEmail` is only `ToLower` + `TrimSpace`.
- **Repro:** `TestFinding_EmailAliasBypassesAccountBucket`
- **Notes:** The IP bucket (100/15 min) still applies. This is an account-key bypass, not a full unlimited oracle.

### F6 — Medium — nil `Limiter` allows unlimited password hashes

- **File:** `auth/login.go:111–116`, `auth/middleware.go:31–33`
- **Requirement:** failed-attempt limiter on login/reauth.
- **Attack:** `Authenticator.Limiter == nil` (zero value). `allowKey` returns ok. Sequential wrong passwords never 429.
- **Repro:** `TestPoC_NilLimiterAllowsUnlimitedFailures` (logs; does not fail — host-duty demonstration)

### F7 — Medium — failed-attempt counters and OAuth flows are process-local

- **File:** `auth/ratelimit.go:33–36`, `auth/oauth_flow.go:40–41`, `auth/oauth.go:119–122`
- **Requirement:** production multi-process hosts share limiter and unfinished flows (plans 6, 8, 13).
- **Attack:** N processes each allow 10 account failures and 10 OAuth starts per IP. There is no Redis/Postgres `FailedAttemptLimiter` or `FlowStore`. `example/main.go:95` pairs `NewMemoryLimiter` with Redis or Postgres sessions when those env vars are set.
- **Repro:** code inspection + `TestPoC_MemoryLimiterKeepsDistinctKeys`. Cross-process race not executed here (single process).

### F8 — Medium — `SecurityHeaders` does not pin CSP against later `Header().Set`

- **File:** `auth/headers.go:12–21`
- **Requirement:** CSP on every response; hosts must not loosen `script-src` / `style-src` (`auth/headers.go:5–7`).
- **Attack:** Inner handler `w.Header().Set("Content-Security-Policy", "default-src *")` after the wrapper. `net/http` last-write-wins; the response sent to the client is the loose policy.
- **Repro:** `TestFinding_HandlerCanOverwriteCSP`
- **Notes:** This is the default `http.ResponseWriter` contract. The wrapper does not use a header-locking response writer.

### F9 — Low — Postgres schema does not enable RLS

- **File:** `auth/postgres/schema.sql:5–8`
- **Requirement:** tenant isolation for session rows (plan 12). Queries filter `account_id` in Go (`auth/postgres/store.go:214–219`), but a stolen connection or ad-hoc SQL sees every tenant.
- **Repro:** read schema; no ENABLE ROW LEVEL SECURITY.

### F10 — Low — unbounded in-process maps

- **File:** `auth/ratelimit.go:41–45` (`failures`/`lockUntil` per key; `pruneLocked` only the current key), `auth/oauth_flow.go:45–46`, `auth/identity.go:108`, `auth/oauth.go:242–246` (`pendingLinkStore`)
- **Requirement:** brief: look for unbounded memory.
- **Attack:** Distinct emails/IPs/`Save` flow IDs grow maps until that key is touched again (limiter) or the process restarts. `TestPoC_MemoryLimiterKeepsDistinctKeys` retains 200 keys.
- **Notes:** Memory backends are documented as single-process/dev.

### F11 — Low — GET handlers mutate OAuth state

- **File:** `auth/oauth.go:255–326` (start: create flow + cookie), `auth/oauth.go:328–407` (callback: Take flow, exchange code, create session)
- **Requirement:** brief: look for state changes on GET. Spec/plans mount these as GET (prefetch / link navigation).
- **Attack:** crawler or prefetch of `/oauth/{provider}/start` creates a flow. Callback must still present the tx cookie, PKCE, state, nonce.

### F12 — Low — `LinkHandler` does not wrap itself with `RequireLogin` / `RequireRecentAuth`

- **File:** `auth/oauth.go:575–597`
- **Requirement:** hosts **must** wrap (`auth/oauth.go:575–577`). Unwrapped POST is unauthenticated (`writeUnauthenticated`) but does **not** enforce recent sign-in.
- **Repro:** composition of `example/main.go:201` is correct; a host that mounts `LinkHandler()` bare skips recent-auth.

---

## Fixer notes (commit 5)

Not a re-review. The findings above are unchanged. This section records what the fixer did. It does not claim the code is complete beyond these changes.

| ID | Action |
|---|---|
| F1 | **Fixed.** Redis `userKey` hex-encodes account and user ids. Regression: `TestUserKeyColonPairsDoNotCollide`, `TestRevokeAllForUserColonIDsDoNotCollide`. |
| F2 | **Fixed.** `Allow` reserves a slot; `Record` consumes it; `Release` drops it on success / non-credential failure. Login and reauth release when IP is limited after account Allow, and on 503. Regression: `TestLoginConcurrentFailuresRespectAccountLimit`, `TestMemoryLimiterConcurrentAllowRespectsLimit`, `TestLoginSuccessReleasesLimiterReservation`. |
| F3 | **Fixed.** Logout validates and revokes every distinct session cookie, not only `len==1`. Regression: `TestLogoutDuplicateCookiesRevoke`. |
| F4 | **Fixed.** `Consume` requires an exact `FlowID` match (empty is not a wildcard). `BindFlow` attaches an issued token to the OAuth start `tx` id. Regression: `TestMemoryInvitationConsumeRequiresBoundFlow`. |
| F5 | **Not fixed (justified).** `normalizeEmail` is `ToLower`+`TrimSpace` only. Plus-aliases are a property of some mailbox providers (for example Gmail), not of RFC 5321 local-parts. Hosts that treat `user` and `user+tag` as the same mailbox must normalize in `PasswordVerifier` before login, or key the limiter themselves. The IP bucket (100/15 min) still applies. `TestFinding_EmailAliasBypassesAccountBucket` is expected to keep failing. |
| F6 | **Not fixed (host duty).** `Authenticator.Limiter == nil` is documented to allow every attempt (tests). Production hosts must set a limiter (`middleware.go` comment; `example/main.go` sets `NewMemoryLimiter`). Fail-closed on nil would change the documented zero value. `TestPoC_NilLimiterAllowsUnlimitedFailures` documents this. |
| F7 | **Not fixed (host duty / documented gap).** `MemoryLimiter` and `MemoryFlowStore` are process-local. Doc already says production multi-process hosts need a shared limiter (Redis limiter is a documented gap). This package does not add a new limiter backend or a new runtime dependency. Hosts that run more than one process must share counters and unfinished OAuth flows themselves. |
| F8 | **Fixed.** `SecurityHeaders` re-applies CSP (and the other headers it sets) on write so a later `Header().Set` cannot loosen them. Regression: `TestSecurityHeadersPinsAgainstHandlerOverwrite`. |
| F9 | **Not fixed (host duty).** `auth/postgres/schema.sql` already states RLS is a host duty: enabling RLS with `current_setting('app.account_id')` would break library queries unless the host SETs that GUC on every connection. Hosts that want RLS must enable it and set the GUC on pooled connections. Library queries still filter `account_id` in Go. |
| F10 | **Not fixed (documented design).** Memory limiter, flow, invitation, and pending-link maps are for tests and single-process development. There is no public cap. Hosts that need bounded, shared state use Redis/Postgres for sessions (F7 for limiter/flows). Adding an eviction policy here would change lockout behavior. |
| F11 | **Not fixed (documented design).** Spec/plans mount OAuth start and callback as GET (IdP redirect and link navigation). Login, logout, reauth, and DBSC register/refresh already reject GET. Callback still requires the tx cookie, PKCE, state, and nonce. Prefetch of `/start` can create a flow; per-IP flow limits still apply. Changing these to POST would break IdP redirect URIs. |
| F12 | **Not fixed (host duty).** `LinkHandler` documents that hosts must wrap it with `RequireLogin` and `RequireRecentAuth`. The bare handler is unauthenticated (`writeUnauthenticated`) and does not enforce recent sign-in by design so hosts compose the wrappers. `example/main.go` wraps it. A host that mounts it bare skips recent-auth. |

---

## Severity counts

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 2 | F1, F2 |
| Medium | 5 | F3, F4, F6, F7, F8 |
| Low | 5 | F5, F9, F10, F11, F12 |

---

## Spec gaps (brief task 3)

- **Routes without middleware:** Handlers are opt-in. `LoginHandler` / `LogoutHandler` / OAuth / DBSC do not call `Protect`. Hosts that skip `auth.Protect` on the mux have no COP and no CSP. `example/main.go:136` wraps the whole mux.
- **GET mutations:** OAuth start and callback (F11). Login, logout, reauth, DBSC register/refresh reject GET.
- **Secrets in logs:** Library `Event` / logout / OAuth fail paths reviewed; tokens and session IDs not passed. Host `http.Server` error logs and reverse proxies were not reviewed.
- **Races across processes:** Memory store, MemoryLimiter, MemoryFlowStore, MemoryInvitationStore, `pendingLinkStore` are mutex-only. Redis `CompareRotation` / `ConsumeChallenge` use Lua; not re-proven here beyond the public Create/Check/Revoke PoC. The Redis user-index collision (F1) is a cross-key integrity bug, not a race.
- **Unsafe template types:** Library does not render login HTML. `HTMXConfigMeta` returns a string meant to be copied as `template.HTML` (`auth/headers.go:27–33`). Host misuse of `template.HTML` for user content is out of scope.
- **Unbounded memory / input:** F10; JWT size capped at 4096; `SafeNext` capped at 2048; password hashing semaphore exists (`auth/login.go:26–37`). Commit 5 closes the Allow/Record race in `MemoryLimiter` (F2); that does not bound the maps (F10).

---

## Vulnerability scan (brief task 4)

Rerun on this review VM with live `https://vuln.go.dev` (DB updated **2026-12-16 21:59:06 UTC**), Postgres and Redis env vars set so store packages load:

```
Go: go1.27.5 linux/amd64
Scanner: govulncheck@v1.11.0 (rebuilt with the same Go 1.27.5 toolchain)
Command: govulncheck ./...
Result: No vulnerabilities found. exit 0
```

Module versions from `go list -m` / `go.mod`:

| Module | Version |
|---|---|
| Go language | **1.27.5** (`go.mod` and `go version`) |
| github.com/golang-jwt/jwt/v5 | v5.4.0 |
| github.com/coreos/go-oidc/v3 | v3.22.0 |
| golang.org/x/oauth2 | v0.38.0 |
| github.com/jackc/pgx/v5 | v5.13.0 |
| github.com/redis/go-redis/v9 | v9.24.1 |
| github.com/go-jose/go-jose/v4 | v4.1.8 (indirect) |

Live sources (not memory):

- https://go.dev/doc/devel/release — **go1.27.5** (2026-12-08) is the latest 1.27 minor; it includes security fixes in `encoding/json`, `mime`, `mime/multipart`, and `net/http`. go1.26.12 is the latest 1.26 line. No newer 1.27 patch was listed on that page at review time.
- jwt/v5 v5.4.0: no known advisories; CVE-2025-30204 / GHSA-mh63-6h87-95cp fixed in 5.2.2.
- pgx/v5 v5.13.0: outside the ranges for CVE-2026-33815/33816, CVE-2026-41889, and GHSA-W9RP-VFRH-Q8VV (fixed in 5.13.0). `govulncheck` reported none.
- oidc v3.22.0, oauth2 v0.38.0, go-redis v9.24.1: `govulncheck` reported none covering this build.

`govulncheck` built with Go 1.26 (module-cache default) **cannot load** this module (`go 1.27.5`). The successful run used GOROOT = Go 1.27.5 toolchain and a govulncheck binary built with that toolchain.

---

## What could not be tested

- Spec v4 text (not in the repo). Checklist items that exist only in that document may be missing.
- Real Chrome / Chromium DBSC (`Secure-Session-*` UA behavior, proof JWT from the browser).
- Live Google or Microsoft identity providers (local `httptest` OIDC only).
- Multi-process deployment (two binaries sharing Redis/Postgres) for limiter, flows, and rotation races.
- Browser-enforced `__Host-` cookie rules, SameSite, and COP (httptest sets cookies and headers; no real browser).
- Host applications other than `example/`: which routes they wrap with `Protect` / `RequireLogin` / `RequireRecentAuth`.
- Postgres Row Level Security as a host GUC setup.
- Fuzz targets (`FuzzValidate`, `FuzzSafeNext`, `FuzzProof`) — not re-run in this review (implementing-agent `review/controls.md` recorded 30s runs).
- Whether slog default handlers or reverse proxies log `Cookie` / `Set-Cookie`.
- Timing side channels on password compare beyond `DummyCompare` being called on failure paths.

---

## PoC index

| Test | Kind |
|---|---|
| `TestAttempt_ForgeAndAlterToken` | blocked |
| `TestAttempt_UseSessionTokenAsBoundType` | blocked |
| `TestAttempt_IatLeeway` | blocked |
| `TestAttempt_SessionAfterLogoutTimeoutAndRevokeAll` | blocked |
| `TestAttempt_RotationReuseAndPendingResend` | blocked |
| `TestAttempt_FailClosedDoesNotClearCookie` | blocked |
| `TestAttempt_DuplicateSessionCookieUnauthenticated` | blocked |
| `TestAttempt_RecentAuthAfterRotation` | blocked |
| `TestAttempt_ReauthOtherUserPassword` | blocked |
| `TestAttempt_CrossOriginProtection` | blocked |
| `TestAttempt_SafeNextOffSite` | blocked |
| `TestAttempt_CSPHeaderExact` | blocked (header value) |
| `TestAttempt_AccountRateLimitSequential` | blocked |
| `TestAttempt_XFFIgnoredWithoutTrustedProxy` | blocked |
| `TestAttempt_DeviceBindingEnforcedAfterGrace` | blocked |
| `TestAttempt_DeviceKeyCannotBeReplaced` | blocked |
| `TestAttempt_AccountScopeUnexported` | blocked |
| `TestAttempt_TenantLookupUsesScope` | blocked |
| `TestAttempt_DBSCRegisterIsPOSTOnly` | blocked |
| `TestAttempt_IdentityIsIssuerAndSubjectOnly` | blocked |
| `TestAttempt_MicrosoftRejectsCommonTenants` | blocked |
| `TestAttempt_OAuthAnotherBrowserAndState` | blocked |
| `TestAttempt_OAuthEmailLookalikeDoesNotSignIn` | blocked |
| `TestAttempt_PostgresAndRedisBackends` | Create/Check/Revoke on memory, Postgres, Redis |
| `TestAttempt_PostgresNoColonCollision` | Postgres index isolation |
| `TestFinding_RedisUserKeyColonCollision` | **fails** — F1 |
| `TestFinding_ConcurrentFailuresBypassAccountLimit` | **fails** — F2 |
| `TestFinding_LogoutSkipsRevokeOnDuplicateCookies` | **fails** — F3 |
| `TestFinding_InvitationNotBoundToOAuthTx` | **fails** — F4 |
| `TestFinding_EmailAliasBypassesAccountBucket` | **fails** — F5 |
| `TestFinding_HandlerCanOverwriteCSP` | **fails** — F8 |
| `TestPoC_NilLimiterAllowsUnlimitedFailures` | documents F6 |
| `TestPoC_MemoryLimiterKeepsDistinctKeys` | documents F10 |

PoCs use only the public `auth` API (`NewTokenService`, `Authenticator` handlers, `Store`, `Protect`, `SafeNext`, `NewOAuth`, Postgres/Redis `Open`). They do not import `auth` internal test hooks.

---

## Re-review (commit 6)

Independent re-review of fixer commit `573ab235311de8f5a3874e902661323c2afdaf04` on top of review commit `b419eaf5a5f3a34cf38a0e06f6269d8f990be682`. Production diffs were read in `auth/` (no `example/` changes). Existing `auth/*_test.go` files and fixer notes were not treated as proof. This section does not claim the code is complete beyond these checks.

Commands on this head (Postgres 16 + Redis 7, env names only): `go build ./...` pass; `go vet ./...` pass; `go test -race ./...` pass (`auth`, `auth/postgres`, `auth/redis`, `example`, `review`); `govulncheck ./...` (govulncheck v1.11.0, Go 1.27.5, vuln DB 2026-12-16) **No vulnerabilities found.**

`go test -tags review ./review`: F1/F2/F8 PoCs now **pass**. F3/F4 PoCs **fail** with “this finding is gone” (inverted assertions; production matches the intended fix). F5 still **fails** as an open Low. New PoCs F13–F15 fail to demonstrate remaining issues.

### F1–F12

| ID | Status | File:line | Notes |
|---|---|---|---|
| F1 | **Fixed** (colon collision) | `auth/redis/store.go:546–549` | `userKey` hex-encodes each id. `TestFinding_RedisUserKeyColonCollision` passes. Lua `deleteScript` / `revokeByPublicScript` still concatenate plaintext ids (`auth/redis/lua.go:34`, `auth/redis/lua.go:58`) — see F13/F14. |
| F2 | **Fixed** | `auth/ratelimit.go:33–36`, `auth/ratelimit.go:92–104`, `auth/login.go:79–97`, `auth/reauth.go:93–108` | `Allow` increments `pending`; `Record`/`Release` consume it. Login/reauth `defer` Release unless `counted`. 40 concurrent wrong passwords: PoC now passes (≤10 × 401). Successful logins Release (`TestAttempt_SuccessfulLoginsReleaseLimiter`). Custom `FailedAttemptLimiter` must implement `Release`; a no-op `Release` plus non-reserving `Allow` would restore the race (no shipped second implementation). |
| F3 | **Fixed** | `auth/login.go:229–246` | Logout iterates distinct cookie values and revokes each valid JWT. `TestFinding_LogoutSkipsRevokeOnDuplicateCookies` fatals “this finding is gone”. |
| F4 | **Fixed** (shipped store) | `auth/identity.go:154`, `auth/identity.go:164–180`, `auth/oauth.go:314–321` | `Consume` requires `browserFlowID == FlowID` (empty is not a wildcard). `BindFlow` at OAuth start when the store implements `InvitationFlowBinder`. `TestFinding_InvitationNotBoundToOAuthTx` fatals “this finding is gone”. Host `InvitationStore` values that do **not** implement `InvitationFlowBinder` still will not bind; that is host duty. |
| F5 | **Justification accepted** | `auth/ratelimit.go:153–155` | Plus-aliases are mailbox-provider specific, not RFC 5321. IP bucket still applies. PoC still fails as expected. |
| F6 | **Justification accepted** | `auth/login.go:121–124`, `auth/middleware.go:31–33` | Nil limiter is the documented test zero value; `example/main.go` sets `NewMemoryLimiter`. Residual: a host that omits Limiter has no lockout. |
| F7 | **Justification accepted** | `auth/ratelimit.go:41–43`, `auth/oauth_flow.go:40–41` | Process-local limiter/flows remain a documented gap. No Redis limiter was added. |
| F8 | **Fixed** | `auth/headers.go:21–27`, `auth/headers.go:39–65` | `pinnedHeaderWriter` re-applies CSP on `WriteHeader`/`Write`/`Flush` and after `ServeHTTP`. `TestFinding_HandlerCanOverwriteCSP` passes. New Low F15: writer is not an `http.Hijacker`. |
| F9 | **Justification accepted** | `auth/postgres/schema.sql:5–8` | RLS remains a host GUC duty; Go queries still filter `account_id`. |
| F10 | **Justification accepted** | `auth/ratelimit.go:47–51` | Unbounded maps are the documented memory/dev backends. |
| F11 | **Justification accepted** | `auth/oauth.go:262–326` | GET start/callback match the spec mount; cookie/PKCE/state/nonce still required. |
| F12 | **Justification accepted** | `auth/oauth.go:575–577` | Hosts must wrap `LinkHandler`; `example/main.go` does. |

### New findings from the fixes

#### F13 — Medium — `RevokeAllForUser` does not read pre-hex Redis user indexes

- **File:** `auth/redis/store.go:546–549` used from `auth/redis/store.go:293`; no dual-read of `prefix:user:`+account+`:`+user
- **Attack / upgrade:** Sessions created before this hex change live in the plaintext user set. After deploy, `RevokeAllForUser` (password change / sign-out-all) SMEMBERS only the hex key. The old session blob remains; `Check` by cookie still succeeds.
- **Repro:** `TestFinding_RedisRevokeAllMissesLegacyPlainUserKey`
- **Not documented** in `auth/redis` package comment or schema.

#### F14 — Low — `Revoke` Lua SREM still uses plaintext `account:user`

- **File:** `auth/redis/lua.go:34`, `auth/redis/lua.go:58`
- **Effect:** `Create` SADDs the hex user key (`KEYS[2]`). `deleteScript` SREMs `ARGV[1] .. ':user:' .. rec.account_id .. ':' .. rec.user_id`. After `Store.Revoke`, the session blob is gone (`Check` → `ErrNoSession`) but the hash remains in the hex set.
- **Repro:** `TestFinding_RedisRevokeLeavesHexUserIndex`
- **Access:** listing skips missing blobs; this is an index leak / extra SMEMBERS work, not a live session.

#### F15 — Low — `pinnedHeaderWriter` is not an `http.Hijacker`

- **File:** `auth/headers.go:30–57`
- **Effect:** `Protect` wraps the whole mux with `SecurityHeaders`. Inner handlers that type-assert `http.Hijacker` (WebSockets) fail even when the underlying writer supports Hijack. `Unwrap` is implemented for `ResponseController`.
- **Repro:** `TestFinding_SecurityHeadersHidesHijacker`

### F2 specifics (reservation leaks / custom limiter)

- Panic or 503 after both `Allow`s: `defer` Releases both keys (`auth/login.go:90–97`).
- Account `Allow` ok, IP `Allow` false: explicit `releaseKey(acctKey)` (`auth/login.go:84–88`).
- Success path: `counted` stays false → Release (not counted as failures).
- `Record` after `Allow` calls `takePending` then appends one timestamp — not double-counted on the MemoryLimiter path.
- `Limiter == nil`: `allowKey`/`recordKey`/`releaseKey` no-ops (F6).
- Interface now requires `Release`. A host limiter that implements `Release` as a no-op and does not reserve in `Allow` can still exceed the cap. Only `MemoryLimiter` ships.

### Critical / High remaining

**None.** F1 (cross-principal Redis revoke) and F2 (concurrent account cap) are closed on this tree. F13 is Medium (upgrade / leftover index), not a remaining cross-tenant collision.

### PoC index updates (this commit)

| Test | Kind after commit 5 |
|---|---|
| `TestFinding_RedisUserKeyColonCollision` | **passes** — F1 collision gone |
| `TestFinding_ConcurrentFailuresBypassAccountLimit` | **passes** — F2 gone |
| `TestFinding_HandlerCanOverwriteCSP` | **passes** — F8 gone |
| `TestFinding_LogoutSkipsRevokeOnDuplicateCookies` | inverted fail — F3 gone |
| `TestFinding_InvitationNotBoundToOAuthTx` | inverted fail — F4 gone |
| `TestFinding_EmailAliasBypassesAccountBucket` | still fails — F5 kept |
| `TestAttempt_SuccessfulLoginsReleaseLimiter` | blocked (no leak on success) |
| `TestFinding_RedisRevokeAllMissesLegacyPlainUserKey` | **fails** — F13 |
| `TestFinding_RedisRevokeLeavesHexUserIndex` | **fails** — F14 |
| `TestFinding_SecurityHeadersHidesHijacker` | **fails** — F15 |

---

## Fixer notes (F13–F15)

Not a re-review. The re-review section above is unchanged. This records what the fixer did for the three issues introduced by the hex user-index and header-pin changes.

| ID | Action |
|---|---|
| F13 | **Fixed.** `RevokeAllForUser` wipes the hex user set and the pre-hex `prefix:user:account:user` set (separate single-key EVALs). Members are deleted only when the session blob's account/user match, so a colliding pre-hex key does not sign out another principal. `ListForUser` also reads both indexes. Regression: `TestRevokeAllForUserRevokesLegacyPlainIndex`, `TestRevokeAllLegacyIndexDoesNotCrossRevokeColonPair`. |
| F14 | **Fixed.** `deleteScript`, `revokeByPublicScript`, and `drop_session` (rotation, challenges, bind-device) SREM the hex-encoded user index (same encoding as `userKey` / Create) and also SREM the legacy plaintext key. Regression: `TestRevokeRemovesHexUserIndexMember`, `TestRevokeByPublicIDRemovesHexUserIndexMember`. |
| F15 | **Fixed.** When the underlying writer is an `http.Hijacker`, `SecurityHeaders` wraps with `pinnedHijackWriter`, which applies pinned headers and forwards `Hijack`. A non-hijacking writer is not advertised as a Hijacker. Regression: `TestSecurityHeadersForwardsHijacker`, `TestSecurityHeadersHidesHijackerWhenInnerLacksIt`. |

---

## Re-review (second; F13–F15)

Independent re-review of fixer commit `08cf83738bf550ad556bdd677ee6d4b1d8c60df5` on top of review commit `57538cb88177b2d78af3a16d4498ae9f4709ddc8`. Production diffs in `auth/redis/lua.go`, `auth/redis/store.go`, and `auth/headers.go` were read against the claims. Existing `auth/*_test.go` files and fixer notes were not treated as proof. This section does not claim the code is complete beyond these checks.

Commands on this head (Postgres 16 + Redis 7, env names only): `go build ./...` pass; `go vet ./...` pass; `go test -race ./...` pass (`auth`, `auth/postgres`, `auth/redis`, `example`, `review`); `govulncheck ./...` (govulncheck v1.11.0, Go 1.27.5, vuln DB 2026-12-16) **No vulnerabilities found.**

`go test -tags review ./review`: F13 PoC `TestFinding_RedisRevokeAllMissesLegacyPlainUserKey` **fails** with “legacy plaintext user index was consulted; this finding is gone”. F14 PoC `TestFinding_RedisRevokeLeavesHexUserIndex` **passes** (hex member removed). F15 PoC `TestFinding_SecurityHeadersHidesHijacker` **fails** with “Hijacker forwarded; this finding is gone”. F1 colon-collision PoC still **passes**. New `TestAttempt_*` checks below **pass**. F3/F4 remain inverted-fail; F5 still **fails** as an open Low. PoCs were not deleted or weakened.

### F13 — Medium — **Fixed**

- **Claim:** `RevokeAllForUser` also EVALs the pre-hex `prefix:user:account:user` set; a member is deleted only when the session blob’s `account_id`/`user_id` match; `ListForUser` reads both indexes and skips mismatched blobs.
- **Checked:** `auth/redis/store.go:293–302` runs `revokeAllScript` on `userKey` then `legacyUserKey`. `auth/redis/lua.go:82–106` SREMs/DELs the blob only when `rec.account_id == want_acct and rec.user_id == want_user`; missing blobs are SREMed; the set is DELed only when empty. `ListForUser` uses `membersUserIndexes` (`auth/redis/store.go:566–582`) and continues on account/user mismatch (`auth/redis/store.go:332–334`) without deleting the foreign member.
- **PoCs:** F13 finding test now inverted-fails. `TestAttempt_RedisLegacyColonPairNotCrossRevoked` moves `review-<suf>-x:y`/`z` and `review-<suf>-x`/`y:z` onto the same legacy key, `RevokeAllForUser` A, Check A is gone, Check B lives, `ListForUser` B length 1.

### F14 — Low — **Fixed**

- **Claim:** `deleteScript`, `revokeByPublicScript`, and `drop_session` SREM the hex-encoded user index and the legacy plaintext key.
- **Checked:** `luaUserIndex` (`auth/redis/lua.go:25–37`) hex-encodes with Lua `%02x` (lowercase, same as `encoding/hex`) and SREMs both keys. Used from `deleteScript` (`auth/redis/lua.go:51`), `revokeByPublicScript` (`auth/redis/lua.go:74`), and `drop_session` (`auth/redis/lua.go:114`) which is inlined into rotation, challenge, and bind-device scripts. Go `sremUserIndexes` (`auth/redis/store.go:585–591`) is the ListForUser stale-member path. `lastSeenScript` does not drop sessions. No other session-removal path was found that SREMs only one index.
- **PoCs:** `TestFinding_RedisRevokeLeavesHexUserIndex` **passes**.

### F15 — Low — **Fixed** (Header map at Hijack/Flush)

- **Claim:** when the underlying writer is an `http.Hijacker`, `SecurityHeaders` uses a wrapper that applies the pinned headers and forwards `Hijack`.
- **Checked:** `auth/headers.go:33–35` selects `pinnedHijackWriter` only if the inner writer is a Hijacker. `Hijack` (`auth/headers.go:84–90`) calls `apply()` then `Hijack()`. `Flush` (`auth/headers.go:64–68`) still applies then flushes; `pinnedHijackWriter` embeds that method.
- **PoCs:** F15 finding test now inverted-fails. `TestAttempt_HijackAppliesPinnedCSP` overwrites CSP then Hijack; map holds the pinned CSP plus the other four security headers. `TestAttempt_FlushAppliesPinnedCSP` overwrites CSP then Flush; map holds the pinned policy.
- **Residual (not a new finding):** `apply()` writes the `http.Header` map. After `Hijack` returns the raw connection, later `Header().Set` and the outer `pw.apply()` after `ServeHTTP` do not rewrite bytes already sent on that connection. A handler that writes its own HTTP response on the hijacked conn can omit CSP. Typical `WriteHeader` then Hijack still goes through `pinnedHeaderWriter.WriteHeader`, which applies the pin first.

### Dual-read / dual-SREM vs F1

Dual-SREM is member-specific (`SREM key hash`), not `DEL` of the set, so it does not revive the colon-split F1 cross-revoke on current hex keys. `revokeAllScript` on a colliding **legacy** key leaves non-matching blobs. `TestFinding_RedisUserKeyColonCollision` still passes on hex `userKey`.

A second alias exists by construction: `legacyUserKey(hex(accountB), hex(userB))` equals `userKey(accountB, userB)`. `TestAttempt_HexIndexNotWipedByCollidingLegacyPrincipal` creates both principals, `RevokeAllForUser` the hex-as-plaintext pair, and Check/List of B stay intact because of the blob account/user match. `ListForUser` of the colliding principal does not return the other principal’s `SessionInfo`.

### New findings

**None.** No new Critical, High, or Medium. F5 remains the open Low from commit 4 (plus-alias emails). Residual Hijack-on-the-wire note is under F15, not a new ID.

### Critical / High / Medium remaining

**None** on this tree. F13 is closed. Open items from earlier reviews are Low (F5) plus accepted host-duty justifications (F6, F7, F9–F12).

### PoC index updates (this commit)

| Test | Kind after 08cf837 |
|---|---|
| `TestFinding_RedisRevokeAllMissesLegacyPlainUserKey` | inverted fail — F13 gone |
| `TestFinding_RedisRevokeLeavesHexUserIndex` | **passes** — F14 gone |
| `TestFinding_SecurityHeadersHidesHijacker` | inverted fail — F15 gone |
| `TestFinding_RedisUserKeyColonCollision` | **passes** — F1 still gone |
| `TestAttempt_RedisLegacyColonPairNotCrossRevoked` | blocked (legacy wipe does not sign out the other colon pair) |
| `TestAttempt_HexIndexNotWipedByCollidingLegacyPrincipal` | blocked (legacy EVAL does not wipe the hex index of `unhex(id)`) |
| `TestAttempt_HijackAppliesPinnedCSP` | blocked (Hijack applies pin to the Header map) |
| `TestAttempt_FlushAppliesPinnedCSP` | blocked (Flush applies pin) |
