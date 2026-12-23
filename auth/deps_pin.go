package auth

// Blank-import the allowed runtime modules not yet referenced from
// production code so go mod tidy keeps them in go.mod.
import (
	_ "github.com/coreos/go-oidc/v3/oidc"
	_ "golang.org/x/oauth2"
)
