//go:build linux

// Package stage11telemetry reports only the operating system view visible to Wings.
// It does not assert that a container namespace is the physical host.
package stage11telemetry

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const MaxCounters = 256

type CPU struct {
	Total uint64 `json:"total"`
	Busy  uint64 `json:"busy"`
}
type IO struct {
	Read  uint64 `json:"read_bytes"`
	Write uint64 `json:"write_bytes"`
}
type Network struct {
	Receive  uint64  `json:"receive_bytes"`
	Transmit uint64  `json:"transmit_bytes"`
	Speed    *uint64 `json:"speed_bps"`
}
type Space struct {
	Total     uint64 `json:"total_bytes"`
	Available uint64 `json:"available_bytes"`
}
type Sample struct {
	Version        int                `json:"version"`
	Scope          string             `json:"scope"`
	Boot           string             `json:"boot"`
	Time           int64              `json:"sampled_at"`
	Uptime         *float64           `json:"uptime_seconds"`
	CPU            map[string]CPU     `json:"cpu"`
	Kernel         string             `json:"kernel,omitempty"`
	CPUModel       string             `json:"cpu_model,omitempty"`
	Memory         *Space             `json:"memory"`
	Swap           *Space             `json:"swap"`
	RootFilesystem *Space             `json:"root_filesystem"`
	Filesystem     *Space             `json:"filesystem"`
	Disk           map[string]IO      `json:"disk_io"`
	Network        map[string]Network `json:"network"`
	Load           []float64          `json:"load"`
	Temperatures   []float64          `json:"temperatures_c"`
}

func read(path string, limit int64) string {
	f, e := os.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return ""
	}
	return string(b)
}
func lines(s string, fn func([]string)) {
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		fn(strings.Fields(sc.Text()))
	}
}
func num(s string) (uint64, bool) {
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil && n <= math.MaxInt64
}
func floating(s string) (float64, bool) {
	n, e := strconv.ParseFloat(s, 64)
	return n, e == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
}
func safe(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c)) {
			return false
		}
	}
	return s != "." && s != ".."
}
func cpus(s string) map[string]CPU {
	m := map[string]CPU{}
	lines(s, func(f []string) {
		if len(f) < 9 || len(m) >= MaxCounters || !strings.HasPrefix(f[0], "cpu") {
			return
		}
		if f[0] != "cpu" {
			if _, e := strconv.Atoi(f[0][3:]); e != nil {
				return
			}
		}
		var t, idle uint64
		for i := 1; i <= 8; i++ {
			v, ok := num(f[i])
			if !ok || v > math.MaxInt64-t {
				return
			}
			t += v
			if i == 4 || i == 5 {
				idle += v
			}
		}
		m[f[0]] = CPU{t, t - idle}
	})
	return m
}
func mem(s string) (*Space, *Space) {
	m := map[string]uint64{}
	lines(s, func(f []string) {
		if len(f) != 3 || f[2] != "kB" {
			return
		}
		n, ok := num(f[1])
		if ok && n <= math.MaxInt64/1024 {
			m[strings.TrimSuffix(f[0], ":")] = n * 1024
		}
	})
	pair := func(a, b string) *Space {
		x, ok := m[a]
		y, ok2 := m[b]
		if !ok || !ok2 || y > x {
			return nil
		}
		return &Space{x, y}
	}
	return pair("MemTotal", "MemAvailable"), pair("SwapTotal", "SwapFree")
}
func disks(s string) map[string]IO {
	m := map[string]IO{}
	lines(s, func(f []string) {
		if len(f) < 14 || len(m) >= MaxCounters || !safe(f[2]) {
			return
		}
		a, ok := num(f[5])
		b, ok2 := num(f[9])
		if ok && ok2 && a <= math.MaxInt64/512 && b <= math.MaxInt64/512 {
			m[f[2]] = IO{a * 512, b * 512}
		}
	})
	return m
}
func networks(s, sys string) map[string]Network {
	m := map[string]Network{}
	for _, l := range strings.Split(s, "\n") {
		p := strings.SplitN(l, ":", 2)
		if len(p) != 2 || len(m) >= MaxCounters {
			continue
		}
		name := strings.TrimSpace(p[0])
		f := strings.Fields(p[1])
		if name == "lo" || !safe(name) || len(f) < 16 {
			continue
		}
		a, ok := num(f[0])
		b, ok2 := num(f[8])
		if !ok || !ok2 {
			continue
		}
		var speed *uint64
		if n, ok := num(strings.TrimSpace(read(filepath.Join(sys, "class/net", name, "speed"), 64))); ok && n > 0 && n <= math.MaxInt64/1000000 {
			v := n * 1000000
			speed = &v
		}
		m[name] = Network{a, b, speed}
	}
	return m
}
func model(s string) string {
	for _, l := range strings.Split(s, "\n") {
		p := strings.SplitN(l, ":", 2)
		if len(p) == 2 && strings.TrimSpace(p[0]) == "model name" {
			v := strings.TrimSpace(p[1])
			if len(v) <= 160 {
				return v
			}
			return ""
		}
	}
	return ""
}
func temps(sys string) []float64 {
	out := []float64{}
	for _, pattern := range []string{"class/thermal/thermal_zone*/temp", "class/hwmon/hwmon*/temp*_input"} {
		paths, _ := filepath.Glob(filepath.Join(sys, pattern))
		for _, p := range paths {
			if len(out) >= 32 {
				return out
			}
			if v, ok := floating(strings.TrimSpace(read(p, 64))); ok && v >= -50000 && v <= 200000 {
				out = append(out, v/1000)
			}
		}
	}
	return out
}
func Collect(data string) (Sample, error) { return collect("/proc", "/sys", data) }
func collect(proc, sys, data string) (Sample, error) {
	s := Sample{Version: 1, Scope: "wings_os_view", Time: time.Now().Unix(), Boot: strings.TrimSpace(read(filepath.Join(proc, "sys/kernel/random/boot_id"), 128))}
	if len(s.Boot) != 36 {
		return s, fmt.Errorf("boot identity unavailable")
	}
	s.Kernel = strings.TrimSpace(read(filepath.Join(proc, "sys/kernel/osrelease"), 256))
	s.CPU = cpus(read(filepath.Join(proc, "stat"), 128*1024))
	s.CPUModel = model(read(filepath.Join(proc, "cpuinfo"), 512*1024))
	s.Memory, s.Swap = mem(read(filepath.Join(proc, "meminfo"), 32*1024))
	s.Disk = disks(read(filepath.Join(proc, "diskstats"), 128*1024))
	s.Network = networks(read(filepath.Join(proc, "net/dev"), 128*1024), sys)
	s.Temperatures = temps(sys)
	if f := strings.Fields(read(filepath.Join(proc, "uptime"), 256)); len(f) > 0 {
		if n, ok := floating(f[0]); ok && n >= 0 {
			s.Uptime = &n
		}
	}
	if f := strings.Fields(read(filepath.Join(proc, "loadavg"), 256)); len(f) >= 3 {
		for _, v := range f[:3] {
			n, ok := floating(v)
			if !ok || n < 0 {
				s.Load = nil
				break
			}
			s.Load = append(s.Load, n)
		}
	}
	space := func(path string) *Space {
		var st syscall.Statfs_t
		if syscall.Statfs(path, &st) == nil && st.Bsize > 0 && st.Blocks <= math.MaxInt64/uint64(st.Bsize) && st.Bavail <= st.Blocks {
			return &Space{st.Blocks * uint64(st.Bsize), st.Bavail * uint64(st.Bsize)}
		}
		return nil
	}
	s.Filesystem = space(data)
	s.RootFilesystem = space("/")
	return s, nil
}
