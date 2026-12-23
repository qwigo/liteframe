package auth

import "github.com/golang-jwt/jwt/v5"

// Claims is the JWT payload for a session token. aud is a JSON string (the
// account/tenant ID). Do not embed jwt.RegisteredClaims: that type writes aud
// as an array by default, and the switch that changes this is process-global.
type Claims struct {
	AccountID  string           `json:"aud"`
	UserID     string           `json:"sub"`
	SessionID  string           `json:"sid"`
	RotationID string           `json:"rid"`
	Issuer     string           `json:"iss"`
	IssuedAt   *jwt.NumericDate `json:"iat"`
	ExpiresAt  *jwt.NumericDate `json:"exp"`
}

var _ jwt.Claims = Claims{}

func (c Claims) GetExpirationTime() (*jwt.NumericDate, error) { return c.ExpiresAt, nil }
func (c Claims) GetIssuedAt() (*jwt.NumericDate, error)       { return c.IssuedAt, nil }
func (c Claims) GetNotBefore() (*jwt.NumericDate, error)      { return nil, nil }
func (c Claims) GetIssuer() (string, error)                   { return c.Issuer, nil }
func (c Claims) GetSubject() (string, error)                  { return c.UserID, nil }
func (c Claims) GetAudience() (jwt.ClaimStrings, error) {
	return jwt.ClaimStrings{c.AccountID}, nil
}
