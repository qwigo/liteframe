# liteframe

Go module: [`github.com/qwigo/liteframe`](https://github.com/qwigo/liteframe)

JWT cookie session library for a server-rendered Go web app. This is the public library repo for [epic #1](https://github.com/qwigo/liteframe/issues/1).

## Requirements

- Go **1.27.5** or a later 1.27 patch (do not use a 1.28 RC)

```bash
go test ./...
```

CI also runs `go vet ./...`, `go test -race ./...`, and `govulncheck ./...`.

## Secrets (public repository)

This repository is **public**. Never commit signing keys, OAuth client secrets, connection strings with credentials, `.env` files with values, or example key material.

Generate a session signing key locally (at least 32 bytes of random data, then base64):

```bash
openssl rand -base64 32
```

Keep the output in the host app's secret store or environment. Do not paste it into this repo, issues, or pull requests.

## Example wiring

`example/main.go` constructs `TokenService`, a session store,
`Protect` (cross-origin protection and SecurityHeaders around the whole
mux), `RequireLogin`,
`RequireRecentAuth` on a stub `/settings/email`, POST `/login`, `/logout`,
and `/reauth`, GET `/sessions`, and optional Google/Microsoft OAuth from:

- `LITEFRAME_ISSUER`
- `LITEFRAME_ACTIVE_KID`
- `LITEFRAME_SESSION_KEYS` — JSON object of key ID to standard-base64 secret
- `LITEFRAME_REDIS_URL` — optional Redis session store (selected first)
- `LITEFRAME_POSTGRES_DSN` — optional Postgres session store (used when Redis URL is unset)
- `LITEFRAME_PUBLIC_BASE` — public origin used as the OAuth redirect base (falls back to `LITEFRAME_ISSUER`)
- `LITEFRAME_GOOGLE_CLIENT_ID` / `LITEFRAME_GOOGLE_CLIENT_SECRET`
- `LITEFRAME_MICROSOFT_CLIENT_ID` / `LITEFRAME_MICROSOFT_CLIENT_SECRET` / `LITEFRAME_MICROSOFT_TENANT_ID`

OAuth client secrets come from the runtime environment only. This is a
public repository: do not commit those values or `.env` files.

Start provider sign-in with a plain link, not a form:

```html
<a href="/oauth/google/start" hx-boost="false">Continue with Google</a>
```

`hx-boost="false"` is required because CSP `form-action` (issue #9) blocks
form redirects to the identity provider. Microsoft app registrations must
enable the `auth_time` optional ID token claim; if `auth_time` is missing
on provider reauth, liteframe does not treat the sign-in as recent
(`MissingAuthTimeMessage`). Tenant IDs must be a specific directory GUID,
never `common`, `organizations`, or `consumers`.

Identities are looked up by exact `(iss, sub)` only. Hosts persist that
pair (unique) and implement `IdentityLookup`. Anonymous OAuth does not
create users.

`MemoryStore` and `MemoryLimiter` are for tests and single-process
development only. They are not cross-process atomic. Session store
selection: `LITEFRAME_REDIS_URL` selects `auth/redis.Store`, else
`LITEFRAME_POSTGRES_DSN` selects `auth/postgres.Store` (hosts apply
`auth/postgres/schema.sql`), else `MemoryStore`. Do not commit the
Redis URL, DSN, passwords, or key values. Hosts implement
`PasswordVerifier` and `Notifier`, and render `/login` and `/reauth`;
liteframe does not ship those pages or a user table.

The session cookie is named `__Host-session` (`Secure`, `HttpOnly`, `Path=/`,
no `Domain`). Wrap the application with `auth.Protect` (that wrapper
also sets SecurityHeaders); enable HSTS in production via
`Config.EnableHSTS` / `OriginConfig.EnableHSTS`. Do not call
`AddInsecureBypassPattern`. Protected handlers read IDs from
`ClaimsFromContext`, never from query or form. Tenant data access takes
`auth.AccountScope` from `ScopeFromContext` (validated claims only) and
includes the account id in the lookup itself. Another tenant's id is 404,
never 403.

## Script-injection protection (host duties)

liteframe ships `SecurityHeaders` (CSP and related headers) and
`HTMXConfigMeta()` for the host base layout. It does **not** ship a
stylesheet, Alpine, or HTMX JavaScript. Hosts must follow the CSP:
move inline scripts into files served from `'self'`. Do not loosen
`script-src` or `style-src`, and do not add script nonces (HTMX can
copy nonces onto injected markup).

Put `.htmx-indicator` rules in the **host** stylesheet (`style-src
'self'`). Use Alpine's `@alpinejs/csp` build and register `Alpine.data`
in a file, not inline. Render user-supplied text with Go `html/template`
only; never pass user content through `template.HTML`, `template.JS`,
`template.URL`, or `template.HTMLAttr`. liteframe does not add an HTML
sanitizer; that is a host duty for any user HTML the host chooses to
render.

Copy `auth.HTMXConfigMeta()` into the base layout as a static HTML
snippet (`historyCacheSize` is 0, `allowEval` and `allowScriptTags` are
false, `selfRequestsOnly` is true). Do not interpolate it through
`html/template` default escaping, which would render the tag as text.

### Outstanding browser tests

Real-Chrome checks (injected `<script>`, `hx-on` handlers, Back after
logout with HTMX history disabled) are host-level. This library does
not add `chromedp` or run those tests. Hosts should cover them in their
own browser suite.
