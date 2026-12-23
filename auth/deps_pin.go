package auth

// Blank-import the allowed runtime modules so go mod tidy keeps them in
// go.mod until later issues use them in production code.
import (
	_ "github.com/coreos/go-oidc/v3/oidc"
	_ "github.com/golang-jwt/jwt/v5"
	_ "golang.org/x/oauth2"
)
