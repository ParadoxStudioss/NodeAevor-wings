package stage17status

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"
)

func TestEndpoint(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("172.18.0.5")}
	if got, e := Endpoint("172.18.0.9", "172.18.0.0/16", "172.18.0.1", 25565, local); e != nil || got != "172.18.0.9:25565" {
		t.Fatal(got, e)
	}
	for _, x := range []string{"127.0.0.1", "172.18.0.1", "172.18.0.5", "172.18.0.0", "172.18.255.255", "8.8.8.8", "172.19.0.2", "::1", "bad"} {
		if _, e := Endpoint(x, "172.18.0.0/16", "172.18.0.1", 25565, local); e == nil {
			t.Fatal(x)
		}
	}
}
func response(t *testing.T, raw []byte, expect bool) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		r := bufio.NewReader(b)
		for i := 0; i < 2; i++ {
			n, e := readVar(r)
			if e != nil {
				done <- e
				return
			}
			if _, e = io.CopyN(io.Discard, r, int64(n)); e != nil {
				done <- e
				return
			}
		}
		_, e := b.Write(raw)
		done <- e
	}()
	got, e := Exchange(a, 25565)
	if expect {
		if e != nil || got.Online != 2 || got.Max != 20 || got.Protocol != 767 {
			t.Fatal(got, e)
		}
	} else if e == nil {
		t.Fatal("accepted invalid status")
	}
	a.Close()
	<-done
}
func TestExchange(t *testing.T) {
	for _, x := range []struct {
		name, body string
		valid      bool
	}{{"valid", `{"version":{"protocol":767},"players":{"online":2,"max":20,"sample":[{"name":"private"}]}}`, true}, {"missing", `{"players":{"online":2,"max":20}}`, false}, {"invalid", `{"version":{"protocol":767},"players":{"online":25,"max":20}}`, false}, {"badjson", `{`, false}} {
		t.Run(x.name, func(t *testing.T) {
			p := new(bytes.Buffer)
			vint(p, 0)
			vint(p, uint32(len(x.body)))
			p.WriteString(x.body)
			w := new(bytes.Buffer)
			packet(w, p.Bytes())
			response(t, w.Bytes(), x.valid)
		})
	}
	t.Run("oversized", func(t *testing.T) { w := new(bytes.Buffer); vint(w, 65537); response(t, w.Bytes(), false) })
}
