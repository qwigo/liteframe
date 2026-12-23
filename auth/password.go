package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync"
)

// ErrInvalidCredentials is returned by PasswordVerifier when the email or
// password is wrong. Login handlers map it to the same HTTP body whether
// the email exists.
var ErrInvalidCredentials = errors.New("auth: invalid credentials")

// InvalidCredentialsMessage is the HTTP body for failed password login.
const InvalidCredentialsMessage = "Invalid credentials."

// PasswordVerifier checks an email and password. Hosts supply the
// implementation; liteframe does not store users or hash passwords.
//
// Verify must take comparable time whether the email is known or not.
// On a lookup miss, call DummyCompare (or hash and compare against a
// dummy digest) before returning ErrInvalidCredentials.
type PasswordVerifier interface {
	Verify(ctx context.Context, email, password string) (accountID, userID string, err error)
}

var (
	dummyOnce   sync.Once
	dummySecret [32]byte
)

func dummyCompareSecret() []byte {
	dummyOnce.Do(func() {
		if _, err := rand.Read(dummySecret[:]); err != nil {
			dummySecret = sha256.Sum256([]byte("liteframe-dummy-password-fallback"))
		}
	})
	return dummySecret[:]
}

// DummyCompare is a timing sink for unknown emails. It hashes password
// against a process-start random value and constant-time compares the
// digest to a dummy. It is not a password hashing system.
func DummyCompare(password string) {
	h := sha256.New()
	_, _ = h.Write(dummyCompareSecret())
	_, _ = h.Write([]byte(password))
	var sum [32]byte
	h.Sum(sum[:0])
	var dummy [32]byte
	subtle.ConstantTimeCompare(sum[:], dummy[:])
}
