// Package stage09clone implements a deliberately offline, reviewed data-only clone.
package stage09clone

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const MaxBytes int64 = 10 * 1024 * 1024 * 1024

var uuidRE = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
var hashRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
var partRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$`)
var secretRE = regexp.MustCompile(`(?i)password|secret|credential|token|private.?key|authorized.?key|config|\.(pem|key|env|json|yaml|yml|toml|ini|properties|sh|php|js|exe|jar)$`)

type Entry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type Plan struct {
	Version              int     `json:"version"`
	Source               string  `json:"source"`
	Destination          string  `json:"destination"`
	Owner                int     `json:"owner_id"`
	Node                 int     `json:"node_id"`
	DestinationNode      int     `json:"destination_node_id,omitempty"`
	Tree                 string  `json:"tree"`
	Bytes                int64   `json:"bytes"`
	DestinationDiskBytes int64   `json:"destination_disk_bytes"`
	Files                []Entry `json:"files"`
	Reviewed             bool    `json:"reviewed_data_only"`
}
type Receipt struct {
	Files       int    `json:"files"`
	Bytes       int64  `json:"bytes"`
	Complete    bool   `json:"complete"`
	Destination string `json:"destination"`
}

func safePath(p string) bool {
	if len(p) > 512 || p == "" {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if !partRE.MatchString(part) || secretRE.MatchString(part) {
			return false
		}
	}
	return true
}
func Decode(data []byte, digest string) (Plan, error) {
	var p Plan
	if len(data) > 524288 || !hashRE.MatchString(digest) || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return p, errors.New("plan digest mismatch")
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return p, errors.New("trailing plan data")
	}
	return p, p.Validate()
}
func (p Plan) Validate() error {
	if (p.Version != 1 && p.Version != 2) || (p.Version == 1 && p.DestinationNode != 0) || (p.Version == 2 && p.DestinationNode < 1) || !p.Reviewed || !uuidRE.MatchString(p.Source) || !uuidRE.MatchString(p.Destination) || p.Source == p.Destination || p.Owner < 1 || p.Node < 1 || !safePath(p.Tree) || strings.Contains(p.Tree, "/") || len(p.Files) == 0 || len(p.Files) > 4096 {
		return errors.New("invalid clone scope")
	}
	seen := map[string]bool{}
	var total int64
	for _, e := range p.Files {
		if !safePath(e.Path) || seen[e.Path] || e.Size < 0 || e.Size > MaxBytes || !hashRE.MatchString(e.SHA256) || total > MaxBytes-e.Size {
			return errors.New("invalid file manifest")
		}
		seen[e.Path] = true
		total += e.Size
	}
	if total != p.Bytes || p.DestinationDiskBytes < 0 || (p.DestinationDiskBytes > 0 && total > p.DestinationDiskBytes) {
		return errors.New("invalid total size")
	}
	for name := range seen {
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			if seen[parent] {
				return errors.New("file/directory collision")
			}
		}
	}
	return nil
}

// Open each component relative to a pinned directory FD. Reject symlinks, special
// files, hardlinks and path escape, including races on ancestor directory names.
func openRelative(root *os.File, name string, dir bool) (*os.File, error) {
	parts := strings.Split(name, "/")
	fd := int(root.Fd())
	var opened []*os.File
	defer func() {
		for _, f := range opened {
			f.Close()
		}
	}()
	for i, part := range parts {
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		if i < len(parts)-1 || dir {
			flags |= syscall.O_DIRECTORY
		}
		next, err := syscall.Openat(fd, part, flags, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(next), part)
		if i == len(parts)-1 {
			return f, nil
		}
		opened = append(opened, f)
		fd = next
	}
	return nil, errors.New("empty relative path")
}

// Execute requires the local operator to stop Wings, both servers and all other
// writers first. It writes ONLY to a brand-new private subtree. A failed operation
// leaves an inaccessible partial tree for operator reconciliation, never overwrites
// existing files, and never starts a server or copies DB credentials/configuration.
func Execute(ctx context.Context, volumes string, p Plan, uid, gid int, offline bool) (Receipt, error) {
	if p.Version != 1 {
		return Receipt{}, errors.New("cross-node plan requires separate reviewed roots")
	}
	return ExecuteBetween(ctx, volumes, volumes, p, uid, gid, offline)
}

// ExecuteBetween copies only reviewed data from an independently transported, offline source snapshot.
// No node credentials or network transport are accepted. Both roots must be operator-controlled.
func ExecuteBetween(ctx context.Context, sourceRoot, volumes string, p Plan, uid, gid int, offline bool) (Receipt, error) {
	var r Receipt
	if p.Version == 2 && (sourceRoot == volumes || p.Node == p.DestinationNode) {
		return r, errors.New("cross-node plan requires distinct source and destination roots and nodes")
	}
	if p.Version == 1 && sourceRoot != volumes {
		return r, errors.New("same-node plan cannot change source root")
	}
	if !filepath.IsAbs(sourceRoot) || filepath.Clean(sourceRoot) != sourceRoot {
		return r, errors.New("canonical source root required")
	}
	sourceResolved, e := filepath.EvalSymlinks(sourceRoot)
	if e != nil || sourceResolved != sourceRoot {
		return r, errors.New("unsafe source root")
	}
	if !offline || uid < 0 || gid < 0 || !filepath.IsAbs(volumes) || filepath.Clean(volumes) != volumes {
		return r, errors.New("offline confirmation and canonical volumes root required")
	}
	if err := p.Validate(); err != nil {
		return r, err
	}
	resolved, err := filepath.EvalSymlinks(volumes)
	if err != nil || resolved != volumes {
		return r, errors.New("unsafe volumes root")
	}
	root, err := os.Open(volumes)
	if err != nil {
		return r, err
	}
	defer root.Close()
	source, err := os.Open(sourceRoot)
	if err != nil {
		return r, err
	}
	defer source.Close()
	src, err := openRelative(source, p.Source+"/"+p.Tree, true)
	if err != nil {
		return r, err
	}
	defer src.Close()
	dst, err := openRelative(root, p.Destination, true)
	if err != nil {
		return r, err
	}
	defer dst.Close()
	if p.DestinationDiskBytes > 0 {
		remaining := p.DestinationDiskBytes - p.Bytes
		count := 0
		// The entire volume is offline. Count logical bytes without following symlinks.
		err = filepath.WalkDir(fmt.Sprintf("/proc/self/fd/%d/.", dst.Fd()), func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if e = ctx.Err(); e != nil {
				return e
			}
			count++
			if count > 1000000 {
				return errors.New("destination inventory budget exceeded")
			}
			if d.Type().IsRegular() {
				st, e := d.Info()
				if e != nil {
					return e
				}
				if st.Size() > remaining {
					return errors.New("destination disk quota exceeded")
				}
				remaining -= st.Size()
			}
			return nil
		})
		if err != nil {
			return r, err
		}
	}
	// The destination volume must be quiesced and under operator control. Use its FD
	// for exclusive creation so a renamed parent cannot redirect the operation.
	if err = syscall.Mkdirat(int(dst.Fd()), p.Tree, 0700); err != nil {
		return r, err
	}
	out, err := openRelative(dst, p.Tree, true)
	if err != nil {
		return r, err
	}
	defer out.Close()
	// /proc/self/fd pins the freshly created private directory. No customer process
	// may run until the tool succeeds and the operator reviews the result.
	target := fmt.Sprintf("/proc/self/fd/%d", out.Fd())
	r.Destination = p.Destination + "/" + p.Tree
	dirs := map[string]bool{}
	for _, e := range p.Files {
		if err = ctx.Err(); err != nil {
			return r, err
		}
		f, er := openRelative(src, e.Path, false)
		if er != nil {
			return r, er
		}
		st, er := f.Stat()
		if er != nil || !st.Mode().IsRegular() || st.Size() != e.Size {
			f.Close()
			return r, errors.New("source file changed or is not regular")
		}
		raw, ok := st.Sys().(*syscall.Stat_t)
		if !ok || raw.Nlink != 1 {
			f.Close()
			return r, errors.New("hardlinked source rejected")
		}
		for parent := filepath.Dir(e.Path); parent != "."; parent = filepath.Dir(parent) {
			dirs[parent] = true
		}
		output := filepath.Join(target, e.Path)
		if er = os.MkdirAll(filepath.Dir(output), 0700); er != nil {
			f.Close()
			return r, er
		}
		dest, er := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if er != nil {
			f.Close()
			return r, er
		}
		h := sha256.New()
		n, er := io.CopyN(io.MultiWriter(dest, h), contextReader{ctx, f}, e.Size)
		var extra [1]byte
		nn, ee := f.Read(extra[:])
		f.Close()
		if er != nil || n != e.Size || nn != 0 || ee != io.EOF || hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
			dest.Close()
			return r, errors.New("source checksum or size changed")
		}
		if er = dest.Sync(); er == nil {
			er = dest.Chown(uid, gid)
		}
		if er == nil {
			er = dest.Chmod(0640)
		}
		closeErr := dest.Close()
		if er == nil {
			er = closeErr
		}
		if er != nil {
			return r, er
		}
		// Read back the published file before counting it as recovered data.
		check, er := os.Open(output)
		if er != nil {
			return r, er
		}
		hash := sha256.New()
		size, er := io.Copy(hash, check)
		check.Close()
		if er != nil || size != e.Size || hex.EncodeToString(hash.Sum(nil)) != e.SHA256 {
			return r, errors.New("destination integrity check failed")
		}
		r.Files++
		r.Bytes += size
	}
	for dir := range dirs {
		path := filepath.Join(target, dir)
		if err = os.Chown(path, uid, gid); err != nil {
			return r, err
		}
		if err = os.Chmod(path, 0750); err != nil {
			return r, err
		}
	}
	if err = out.Sync(); err != nil {
		return r, err
	}
	if err = out.Chown(uid, gid); err != nil {
		return r, err
	}
	if err = out.Chmod(0750); err != nil {
		return r, err
	}
	if err = dst.Sync(); err != nil {
		return r, err
	}
	r.Complete = true
	return r, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}
