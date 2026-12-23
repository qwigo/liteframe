package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// TokenTypeSession is the JWT typ for the __Host-session cookie.
	TokenTypeSession = "session+jwt"
	// TokenTypeSessionBound is the JWT typ for the __Host-session-bound cookie.
	TokenTypeSessionBound = "session-bound+jwt"

	maxTokenBytes = 4096
	tokenLeeway   = 30 * time.Second
)

var (
	errTokenTooLarge = errors.New("token exceeds maximum size")
	errInvalidHeader = errors.New("invalid token header")
	errUnknownKID    = errors.New("unknown key id")
	errUnknownType   = errors.New("auth: unknown token type")
	errEmptyClaim    = errors.New("required claim is empty")
	errMissingIAT    = errors.New("missing iat")
)

// Sign returns a compact JWT of typ with iss, iat, and exp set from config
// and the injectable clock. Header fields are exactly alg=HS256, typ, and kid.
func (s *TokenService) Sign(typ string, c Claims) (string, error) {
	if typ != TokenTypeSession && typ != TokenTypeSessionBound {
		return "", errUnknownType
	}
	if err := requireIDs(&c); err != nil {
		return "", fmt.Errorf("auth: %w", err)
	}
	now := s.clock.Now()
	c.Issuer = s.issuer
	c.IssuedAt = jwt.NewNumericDate(now)
	if c.ExpiresAt == nil {
		lifetime := s.absolute
		if typ == TokenTypeSessionBound {
			lifetime = boundTokenLifetime
		}
		c.ExpiresAt = jwt.NewNumericDate(now.Add(lifetime))
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	tok.Header[jwt.HeaderType] = typ
	tok.Header[jwt.HeaderKeyID] = s.activeKID
	key, ok := s.keys[s.activeKID]
	if !ok {
		return "", errors.New("auth: active signing key is missing")
	}
	return tok.SignedString(key)
}

// Validate parses tokenString and returns claims only when every check
// succeeds. On any error the claims pointer is nil and err is ErrInvalidToken
// wrapping the cause. expectedTyp must match the JWT header typ
// (TokenTypeSession or TokenTypeSessionBound).
func (s *TokenService) Validate(tokenString, expectedTyp string) (*Claims, error) {
	if len(tokenString) > maxTokenBytes {
		return nil, invalidToken(errTokenTooLarge)
	}
	claims := &Claims{}
	_, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		s.keyFunc(expectedTyp),
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithIssuer(s.issuer),
		jwt.WithStrictDecoding(),
		jwt.WithLeeway(tokenLeeway),
		jwt.WithTimeFunc(func() time.Time { return s.clock.Now() }),
	)
	if err != nil {
		return nil, invalidToken(err)
	}
	if err := requireSessionIDs(claims); err != nil {
		return nil, invalidToken(err)
	}
	return claims, nil
}

func (s *TokenService) keyFunc(expectedTyp string) jwt.Keyfunc {
	return func(tok *jwt.Token) (any, error) {
		if err := checkHeader(tok.Header, expectedTyp); err != nil {
			return nil, err
		}
		kid, _ := tok.Header[jwt.HeaderKeyID].(string)
		key, ok := s.keys[kid]
		if !ok {
			return nil, errUnknownKID
		}
		return key, nil
	}
}

func checkHeader(h map[string]any, expectedTyp string) error {
	if len(h) != 3 {
		return errInvalidHeader
	}
	if _, ok := h[jwt.HeaderAlgorithm]; !ok {
		return errInvalidHeader
	}
	typ, _ := h[jwt.HeaderType].(string)
	if typ != expectedTyp {
		return errInvalidHeader
	}
	kid, ok := h[jwt.HeaderKeyID].(string)
	if !ok || kid == "" {
		return errInvalidHeader
	}
	return nil
}

func requireIDs(c *Claims) error {
	if c.AccountID == "" || c.UserID == "" || c.SessionID == "" || c.RotationID == "" {
		return errEmptyClaim
	}
	return nil
}

func requireSessionIDs(c *Claims) error {
	if err := requireIDs(c); err != nil {
		return err
	}
	if c.IssuedAt == nil {
		return errMissingIAT
	}
	return nil
}
