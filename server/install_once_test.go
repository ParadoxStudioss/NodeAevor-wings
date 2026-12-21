package server

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestInstallationReservationLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		prepareErr, executeErr error
	}{
		{"success", nil, nil}, {"prepare failure", errors.New("prepare"), nil}, {"script failure", nil, errors.New("script")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var prepared, executed, failed, released atomic.Int32
			run := runInstallationOnce(func() { released.Add(1) }, func() error { prepared.Add(1); return tc.prepareErr }, func() error { executed.Add(1); return tc.executeErr }, func(err error) {
				if !errors.Is(err, tc.prepareErr) {
					t.Error("wrong preparation result")
				}
				failed.Add(1)
			})
			want := tc.prepareErr
			if want == nil {
				want = tc.executeErr
			}
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if !errors.Is(run(), want) {
						t.Error("wrong result")
					}
				}()
			}
			wg.Wait()
			if prepared.Load() != 1 || released.Load() != 1 {
				t.Fatalf("prepare/release counts: %d/%d", prepared.Load(), released.Load())
			}
			if tc.prepareErr != nil {
				if failed.Load() != 1 || executed.Load() != 0 {
					t.Fatal("preparation failure executed a script or failed to report")
				}
			} else if failed.Load() != 0 || executed.Load() != 1 {
				t.Fatal("script was not executed exactly once")
			}
		})
	}
}
