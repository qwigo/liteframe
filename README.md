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

`example/main.go` constructs `TokenService`, an in-memory session store,
`Protect` (cross-origin protection around the whole mux), `RequireLogin`,
`RequireRecentAuth` on a stub `/settings/email`, POST `/login`, `/logout`,
and `/reauth`, and GET `/sessions` from:

- `LITEFRAME_ISSUER`
- `LITEFRAME_ACTIVE_KID`
- `LITEFRAME_SESSION_KEYS` — JSON object of key ID to standard-base64 secret

`MemoryStore` and `MemoryLimiter` are for tests and single-process
development only. They are not cross-process atomic. Do not commit key
values. Hosts implement `PasswordVerifier` and `Notifier`, and render
`/login` and `/reauth`; liteframe does not ship those pages or a user table.

The session cookie is named `__Host-session` (`Secure`, `HttpOnly`, `Path=/`,
no `Domain`). Wrap the application with `auth.Protect`; enable HSTS in
production via `Config.EnableHSTS` / `OriginConfig.EnableHSTS`. Do not call
`AddInsecureBypassPattern`. Protected handlers read IDs from
`ClaimsFromContext`, never from query or form.
