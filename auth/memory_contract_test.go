package auth_test

import (
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
	"github.com/qwigo/liteframe/auth/storetest"
)

func TestMemoryStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T, clk auth.Clock, idle, absolute time.Duration, status auth.PrincipalStatus) auth.Store {
		t.Helper()
		return auth.NewMemoryStore(clk, idle, absolute, status)
	})
}
