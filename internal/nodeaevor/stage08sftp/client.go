// Package stage08sftp binds the replication contract to pinned OpenSSH SFTP.
package stage08sftp

import (
	"context"
	"errors"
	"github.com/pkg/sftp"
	"github.com/pterodactyl/wings/internal/nodeaevor/stage08replication"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

type Config struct {
	ID, Host, User, Root, HostKey, PrivateKeyFile string
	Port                                          int
}

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
var userPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

func New(c Config) (*stage08replication.SFTPDestination, error) {
	if !hostPattern.MatchString(c.Host) || !userPattern.MatchString(c.User) || c.Port < 1 || c.Port > 65535 || !filepath.IsAbs(c.PrivateKeyFile) || filepath.Clean(c.PrivateKeyFile) != c.PrivateKeyFile {
		return nil, stage08replication.ErrInvalidRequest
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostKey))
	if err != nil {
		return nil, errors.New("invalid pinned SFTP host key")
	}
	return stage08replication.NewSFTPDestination(c.ID, c.Root, func(ctx context.Context) (stage08replication.SFTPTransport, error) {
		resolved, e := filepath.EvalSymlinks(c.PrivateKeyFile)
		if e != nil || resolved != c.PrivateKeyFile {
			return nil, errors.New("invalid SFTP key path")
		}
		f, e := os.OpenFile(c.PrivateKeyFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, errors.New("SFTP key unavailable")
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 65536 {
			return nil, errors.New("invalid private SFTP key")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("SFTP key owner mismatch")
		}
		raw, e := io.ReadAll(io.LimitReader(f, 65537))
		if e != nil {
			return nil, errors.New("SFTP key unavailable")
		}
		signer, e := ssh.ParsePrivateKey(raw)
		for i := range raw {
			raw[i] = 0
		}
		if e != nil {
			return nil, errors.New("SFTP key invalid")
		}
		addr := net.JoinHostPort(c.Host, fmtPort(c.Port))
		dialer := net.Dialer{Timeout: 10 * time.Second}
		conn, e := dialer.DialContext(ctx, "tcp", addr)
		if e != nil {
			return nil, errors.New("SFTP connection failed")
		}
		deadline := time.Now().Add(10 * time.Minute)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		cfg := &ssh.ClientConfig{User: c.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(key), Timeout: 10 * time.Second}
		sc, chans, reqs, e := ssh.NewClientConn(conn, addr, cfg)
		if e != nil {
			stop()
			conn.Close()
			return nil, errors.New("SFTP authentication failed")
		}
		sshClient := ssh.NewClient(sc, chans, reqs)
		client, e := sftp.NewClient(sshClient)
		if e != nil {
			stop()
			sshClient.Close()
			return nil, errors.New("SFTP subsystem unavailable")
		}
		session := &transport{client, sshClient, stop}
		real, e := client.RealPath(c.Root)
		if e != nil || real != c.Root || path.Clean(real) != real {
			session.Close()
			return nil, errors.New("SFTP destination is not canonical")
		}
		info, e := client.Lstat(real)
		if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			session.Close()
			return nil, errors.New("SFTP directory must be private")
		}
		if _, ok := client.HasExtension("hardlink@openssh.com"); !ok {
			session.Close()
			return nil, errors.New("exclusive SFTP publication unavailable")
		}
		if _, ok := client.HasExtension("fsync@openssh.com"); !ok {
			session.Close()
			return nil, errors.New("SFTP durable staging unavailable")
		}
		return session, nil
	})
}
func fmtPort(p int) string { return strconv.Itoa(p) }

type transport struct {
	c    *sftp.Client
	ssh  *ssh.Client
	stop func() bool
}

func (t *transport) Close() error                         { t.stop(); _ = t.c.Close(); return t.ssh.Close() }
func (t *transport) Lstat(p string) (os.FileInfo, error)  { return t.c.Lstat(p) }
func (t *transport) Open(p string) (io.ReadCloser, error) { return t.c.Open(p) }
func (t *transport) CreateExclusive(p string) (stage08replication.RemoteFile, error) {
	return t.c.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
}
func (t *transport) HardLink(a, b string) error { return t.c.Link(a, b) }
func (t *transport) Remove(p string) error      { return t.c.Remove(p) }
