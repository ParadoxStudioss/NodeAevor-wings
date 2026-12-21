package stage17lease

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestAdmissionAndStaleRelease(t *testing.T) {
	var g Gate
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	r1, e := g.Enter()
	if e != nil {
		t.Fatal(e)
	}
	r2, e := g.Enter()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Acquire(a); !errors.Is(e, ErrBusy) {
		t.Fatal("in-flight operations not fenced")
	}
	r1()
	r1()
	if _, e = g.Acquire(a); !errors.Is(e, ErrBusy) {
		t.Fatal("double release undercounted readers")
	}
	r2()
	old, e := g.Acquire(a)
	if e != nil || !g.Held() {
		t.Fatal("exclusive acquisition failed", e)
	}
	if _, e = g.Enter(); !errors.Is(e, ErrBusy) {
		t.Fatal("ordinary writer admitted")
	}
	if _, e = g.Acquire(b); !errors.Is(e, ErrBusy) {
		t.Fatal("second owner admitted")
	}
	if !old.Release() {
		t.Fatal("release failed")
	}
	cur, e := g.Acquire(b)
	if e != nil {
		t.Fatal(e)
	}
	if old.Release() || !g.Held() {
		t.Fatal("stale release cleared new lease")
	}
	if !cur.Release() {
		t.Fatal("new release failed")
	}
	if _, e = g.Acquire("invalid"); e == nil {
		t.Fatal("invalid attempt admitted")
	}
}
func TestConcurrentAdmission(t *testing.T) {
	var g Gate
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				release, e := g.Enter()
				if e == nil {
					if g.Held() {
						t.Error("exclusive owner overlaps active operation")
					}
					release()
				}
			}
		}()
	}
	for i := 0; i < 1000; i++ {
		ticket, e := g.Acquire(strings.Repeat("a", 32))
		if e == nil {
			if _, e := g.Enter(); e == nil {
				t.Error("entered exclusive gate")
			}
			ticket.Release()
		}
	}
	wg.Wait()
	ticket, e := g.Acquire(strings.Repeat("b", 32))
	if e != nil {
		t.Fatal(e)
	}
	ticket.Release()
}
