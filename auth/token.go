package auth

import "errors"

const (
	// TokenTypeSession is the JWT typ for the __Host-session cookie.
	TokenTypeSession = "session+jwt"
	// TokenTypeSessionBound is the JWT typ for the __Host-session-bound cookie.
	TokenTypeSessionBound = "session-bound+jwt"
)

// Sign creates a JWT of the given typ. Unimplemented until the happy-path commit.
func (s *TokenService) Sign(typ string, c Claims) (string, error) {
	return "", errors.New("auth: not implemented")
}

// Validate parses and verifies a JWT, expecting typ. Unimplemented until the
// happy-path commit.
func (s *TokenService) Validate(token, expectedTyp string) (*Claims, error) {
	return nil, errors.New("auth: not implemented")
}
