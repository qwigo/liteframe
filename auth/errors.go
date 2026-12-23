package auth

import "errors"

// ErrInvalidToken is returned by TokenService.Validate for every validation
// failure. The cause is wrapped for logs; callers should use errors.Is.
var ErrInvalidToken = errors.New("auth: invalid token")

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
