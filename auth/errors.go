package auth

import "errors"

// ErrInvalidToken is returned by TokenService.Validate for every validation
// failure. The cause is wrapped for logs; callers should use errors.Is.
var ErrInvalidToken = errors.New("auth: invalid token")

// ErrNoSession is returned by Store.Check when the session is missing, the
// account or user does not match, a timeout has passed, or the principal is
// disabled. Other store failures must not be converted to ErrNoSession
// (middleware maps those to HTTP 503).
var ErrNoSession = errors.New("auth: no session")

var errAccountUserRequired = errors.New("auth: account id and user id are required")

// ErrChallengeInvalid is returned by Store.ConsumeChallenge when the
// challenge is missing, expired, empty, or already consumed.
var ErrChallengeInvalid = errors.New("auth: challenge is invalid")

// ErrDeviceKeyPresent is returned by Store.BindDevice when a public key is
// already stored. The existing key is unchanged.
var ErrDeviceKeyPresent = errors.New("auth: device key already stored")

// ErrDeviceKeyRequired is returned by Store.BindDevice when publicKey is empty.
var ErrDeviceKeyRequired = errors.New("auth: device public key is required")

type invalidTokenError struct {
	cause error
}

func (e *invalidTokenError) Error() string {
	if e.cause == nil {
		return ErrInvalidToken.Error()
	}
	return ErrInvalidToken.Error() + ": " + e.cause.Error()
}

func (e *invalidTokenError) Unwrap() error {
	return e.cause
}

func (e *invalidTokenError) Is(target error) bool {
	return target == ErrInvalidToken
}

func invalidToken(err error) error {
	if err == nil {
		return ErrInvalidToken
	}
	return &invalidTokenError{cause: err}
}
