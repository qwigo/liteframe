package auth

import (
	"sync"
	"testing"
)

func TestDummyCompareConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			DummyCompare("password")
		}()
	}
	wg.Wait()
}
