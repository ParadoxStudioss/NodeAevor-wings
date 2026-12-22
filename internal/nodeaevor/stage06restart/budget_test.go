package stage06restart

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWindow(t *testing.T) {
	var b Budget
	now := time.Unix(1000, 0)
	if !b.Reserve(now, 2, time.Minute, 10*time.Second) {
		t.Fatal("first")
	}
	if b.Reserve(now.Add(time.Second), 2, time.Minute, 10*time.Second) {
		t.Fatal("cooldown")
	}
	if !b.Reserve(now.Add(10*time.Second), 2, time.Minute, 10*time.Second) {
		t.Fatal("second")
	}
	if b.Reserve(now.Add(20*time.Second), 2, time.Minute, 10*time.Second) {
		t.Fatal("limit")
	}
	if b.Reserve(now, 2, time.Minute, 0) {
		t.Fatal("clock regression")
	}
	if !b.Reserve(now.Add(time.Minute), 2, time.Minute, 10*time.Second) {
		t.Fatal("expiry")
	}
}
func TestConcurrent(t *testing.T) {
	var b Budget
	var n atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.Reserve(time.Unix(1000, 0), 3, time.Minute, 0) {
				n.Add(1)
			}
		}()
	}
	wg.Wait()
	if n.Load() != 3 {
		t.Fatalf("admitted %d", n.Load())
	}
}
func TestInvalid(t *testing.T) {
	var b Budget
	now := time.Unix(1000, 0)
	if !b.Reserve(now, 0, 0, 0) {
		t.Fatal("disabled")
	}
	for _, n := range []int{-1, 11} {
		if b.Reserve(now, n, time.Minute, 0) {
			t.Fatal("invalid limit")
		}
	}
	if b.Reserve(now, 1, time.Second, 0) || b.Reserve(now, 1, time.Minute, 2*time.Minute) || b.Reserve(now, 1, time.Minute, -time.Second) {
		t.Fatal("invalid bounds")
	}
}
