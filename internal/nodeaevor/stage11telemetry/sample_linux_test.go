//go:build linux

package stage11telemetry

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, root, path, value string) {
	t.Helper()
	p := filepath.Join(root, path)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte(value), 0600); e != nil {
		t.Fatal(e)
	}
}
func TestSeededSampler(t *testing.T) {
	p, s, d := t.TempDir(), t.TempDir(), t.TempDir()
	put(t, p, "sys/kernel/random/boot_id", "01234567-0123-4567-89ab-0123456789ab\n")
	put(t, p, "stat", "cpu 100 2 30 400 20 1 4 3 999 999\ncpu0 60 0 10 200 3 0 1 0\ncpu1 40 2 20 200 17 1 3 3\n")
	put(t, p, "meminfo", "MemTotal: 1024 kB\nMemAvailable: 256 kB\nSwapTotal: 128 kB\nSwapFree: 64 kB\n")
	put(t, p, "cpuinfo", "model name : Test processor\n")
	put(t, p, "diskstats", "8 0 sda 1 0 40 5 2 0 60 7 0 0 0\n")
	put(t, p, "net/dev", "lo: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\neth0: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\neth1: 500 0 0 0 0 0 0 0 700 0 0 0 0 0 0 0\n")
	put(t, s, "class/net/eth0/speed", "1000\n")
	put(t, s, "class/net/eth1/speed", "-1\n")
	put(t, p, "uptime", "123.25 900\n")
	put(t, p, "loadavg", "0.1 0.2 0.3 1/100 10\n")
	put(t, s, "class/thermal/thermal_zone0/temp", "51000\n")
	put(t, s, "class/hwmon/hwmon0/temp1_input", "999999\n")
	v, e := collect(p, s, d)
	if e != nil {
		t.Fatal(e)
	}
	t.Run("CPU", func(t *testing.T) {
		if v.CPU["cpu"].Total != 560 || v.CPU["cpu"].Busy != 140 || len(v.CPU) != 3 || v.CPUModel != "Test processor" {
			t.Fatalf("unexpected CPU: %+v", v.CPU)
		}
	})
	t.Run("memory", func(t *testing.T) {
		if v.Memory.Total != 1048576 || v.Memory.Available != 262144 || v.Swap.Total != 131072 || v.Swap.Available != 65536 {
			t.Fatal("wrong byte units")
		}
	})
	t.Run("disk", func(t *testing.T) {
		if v.Disk["sda"].Read != 20480 || v.Disk["sda"].Write != 30720 || v.Filesystem == nil || v.Filesystem.Available > v.Filesystem.Total {
			t.Fatal("wrong disk values")
		}
	})
	t.Run("network", func(t *testing.T) {
		if len(v.Network) != 2 || v.Network["eth0"].Receive != 100 || v.Network["eth0"].Transmit != 200 || *v.Network["eth0"].Speed != 1000000000 || v.Network["eth1"].Speed != nil {
			t.Fatal("wrong network values")
		}
	})
	t.Run("load", func(t *testing.T) {
		if *v.Uptime != 123.25 || len(v.Load) != 3 || v.Load[2] != .3 || len(v.Temperatures) != 1 || v.Temperatures[0] != 51 {
			t.Fatal("wrong gauges")
		}
	})
	t.Run("wire", func(t *testing.T) {
		b, e := json.Marshal(v)
		if e != nil || len(b) > 262144 || !strings.Contains(string(b), `"scope":"wings_os_view"`) {
			t.Fatal("wire contract")
		}
	})
}
func TestMissingAndInvalidCounters(t *testing.T) {
	p, s := t.TempDir(), t.TempDir()
	if _, e := collect(p, s, p); e == nil {
		t.Fatal("missing boot accepted")
	}
	put(t, p, "sys/kernel/random/boot_id", "01234567-0123-4567-89ab-0123456789ab\n")
	put(t, p, "stat", "cpu 100 0 10 -1 0 0 0 0\n")
	put(t, p, "meminfo", "MemTotal: 1 kB\nMemAvailable: 2 kB\n")
	put(t, p, "loadavg", "NaN 2 3\n")
	v, e := collect(p, s, filepath.Join(p, "absent"))
	if e != nil || len(v.CPU) != 0 || v.Memory != nil || v.Swap != nil || v.Filesystem != nil || v.Uptime != nil || len(v.Temperatures) != 0 || len(v.Load) != 0 {
		t.Fatalf("unsupported became known: %+v %v", v, e)
	}
}
func TestBounds(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&b, "cpu%d 1 0 0 0 0 0 0 0\n", i)
	}
	if len(cpus(b.String())) != MaxCounters {
		t.Fatal("core limit")
	}
	r := t.TempDir()
	put(t, r, "large", strings.Repeat("a", 65))
	if read(filepath.Join(r, "large"), 64) != "" {
		t.Fatal("oversize accepted")
	}
	if safe("../x") || safe(".") || safe("x\n") {
		t.Fatal("unsafe name")
	}
	if _, ok := num("9223372036854775808"); ok {
		t.Fatal("overflow accepted")
	}
}
func TestLocalLinuxObservations(t *testing.T) {
	a, e := Collect(t.TempDir())
	if e != nil {
		t.Skipf("no visible proc boot identity: %v", e)
	}
	if a.Memory == nil || a.CPU["cpu"].Total == 0 || a.Uptime == nil {
		t.Fatal("expected Linux proc counters")
	}
	start := time.Now()
	var n uint64
	for time.Since(start) < 250*time.Millisecond {
		n = n*1664525 + 1013904223
	}
	b, e := Collect(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if a.Boot != b.Boot || *b.Uptime < *a.Uptime || b.CPU["cpu"].Total <= a.CPU["cpu"].Total || b.CPU["cpu"].Busy < a.CPU["cpu"].Busy {
		t.Fatal("counter progression invalid")
	}
	t.Logf("local OS-view CPU total delta=%d busy delta=%d; mem total=%d; sink=%d", b.CPU["cpu"].Total-a.CPU["cpu"].Total, b.CPU["cpu"].Busy-a.CPU["cpu"].Busy, b.Memory.Total, n)
}
