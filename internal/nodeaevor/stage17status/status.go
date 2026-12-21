// Package stage17status implements a bounded read-only Java status exchange.
package stage17status

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"time"
)

const limit = 65536

type Counts struct {
	Online   int `json:"online"`
	Max      int `json:"max"`
	Protocol int `json:"protocol"`
}

// Only a Docker-inspected private bridge endpoint may be probed. No request parameters.
func Endpoint(address, subnet, gateway string, port int, local []netip.Addr) (string, error) {
	ip, e := netip.ParseAddr(address)
	p, pe := netip.ParsePrefix(subnet)
	gw, ge := netip.ParseAddr(gateway)
	if e != nil || pe != nil || ge != nil || !p.Addr().Is4() || p.Bits() > 30 || !ip.Is4() || !ip.IsPrivate() || !p.Contains(ip) || !p.Contains(gw) || ip == gw || ip == p.Masked().Addr() || port < 1 || port > 65535 {
		return "", errors.New("unsupported private container endpoint")
	}
	base := p.Masked().Addr().As4()
	broadcast := binary.BigEndian.Uint32(base[:]) | (uint32(0xffffffff) >> uint(p.Bits()))
	actual := ip.As4()
	if binary.BigEndian.Uint32(actual[:]) == broadcast {
		return "", errors.New("broadcast is not a game container")
	}
	for _, a := range local {
		if ip == a.Unmap() {
			return "", errors.New("host address is not a game container")
		}
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func vint(w *bytes.Buffer, n uint32) {
	for n >= 128 {
		w.WriteByte(byte(n&127) | 128)
		n >>= 7
	}
	w.WriteByte(byte(n))
}
func readVar(r *bufio.Reader) (int, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		b, e := r.ReadByte()
		if e != nil {
			return 0, e
		}
		if i == 4 && b&0xf0 != 0 {
			return 0, errors.New("invalid varint")
		}
		v |= uint32(b&127) << uint(7*i)
		if b&128 == 0 {
			if v > 2147483647 {
				return 0, errors.New("negative varint")
			}
			return int(v), nil
		}
	}
	return 0, errors.New("invalid varint")
}
func packet(w *bytes.Buffer, p []byte) { vint(w, uint32(len(p))); w.Write(p) }

// Exchange does not enter the login state and never requests or returns player identities.
func Exchange(conn net.Conn, port int) (Counts, error) { return exchange(conn, port, "") }
func exchange(conn net.Conn, port int, expected string) (Counts, error) {
	var zero Counts
	if port < 1 || port > 65535 {
		return zero, errors.New("invalid port")
	}
	if e := conn.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
		return zero, e
	}
	h := new(bytes.Buffer)
	vint(h, 0)
	vint(h, 0xffffffff)
	vint(h, 9)
	h.WriteString("localhost")
	_ = binary.Write(h, binary.BigEndian, uint16(port))
	vint(h, 1)
	w := new(bytes.Buffer)
	packet(w, h.Bytes())
	packet(w, []byte{0})
	if n, e := conn.Write(w.Bytes()); e != nil || n != w.Len() {
		return zero, errors.New("status write failed")
	}
	r := bufio.NewReader(conn)
	n, e := readVar(r)
	if e != nil || n < 1 || n > limit {
		return zero, errors.New("invalid status length")
	}
	raw := make([]byte, n)
	if _, e = io.ReadFull(r, raw); e != nil {
		return zero, e
	}
	body := bytes.NewReader(raw)
	b := bufio.NewReader(body)
	id, e := readVar(b)
	if e != nil || id != 0 {
		return zero, errors.New("invalid status packet")
	}
	size, e := readVar(b)
	if e != nil || size < 1 || size != b.Buffered()+body.Len() {
		return zero, errors.New("invalid status body size")
	}
	data := make([]byte, size)
	if _, e = io.ReadFull(b, data); e != nil {
		return zero, e
	}
	var d struct {
		Version struct {
			Protocol *int   `json:"protocol"`
			Name     string `json:"name"`
		} `json:"version"`
		Players struct {
			Online *int `json:"online"`
			Max    *int `json:"max"`
		} `json:"players"`
	}
	if e = json.Unmarshal(data, &d); e != nil || d.Version.Protocol == nil || d.Players.Online == nil || d.Players.Max == nil {
		return zero, errors.New("invalid Minecraft status")
	}
	v, o, m := *d.Version.Protocol, *d.Players.Online, *d.Players.Max
	if v < 0 || v > 2147483647 || o < 0 || m < 0 || o > m || m > 100000 {
		return zero, errors.New("invalid counts")
	}
	if expected != "" {
		if len(d.Version.Name) > 128 || !regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}$`).MatchString(expected) || !regexp.MustCompile(`(^|[^0-9.])`+regexp.QuoteMeta(expected)+`($|[^0-9.])`).MatchString(d.Version.Name) {
			return Counts{o, m, v}, errors.New("reviewed Minecraft version not observed")
		}
	}
	return Counts{o, m, v}, nil
}
func Probe(ctx context.Context, endpoint string, port int) (Counts, error) {
	d := net.Dialer{Timeout: time.Second}
	conn, e := d.DialContext(ctx, "tcp4", endpoint)
	if e != nil {
		return Counts{}, e
	}
	defer conn.Close()
	return Exchange(conn, port)
}

// ProbeVersion also checks the reviewed game version. It is an observation of
// the Java status protocol, not cryptographic proof of a server binary.
func ProbeVersion(ctx context.Context, endpoint string, port int, game string) (Counts, error) {
	d := net.Dialer{Timeout: time.Second}
	conn, e := d.DialContext(ctx, "tcp4", endpoint)
	if e != nil {
		return Counts{}, e
	}
	defer conn.Close()
	return exchange(conn, port, game)
}
