package stage14crash

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var mu sync.Mutex

const Limit = 128
const Window = 300

type Signal struct {
	ID      string `json:"uuid"`
	Count   int    `json:"count"`
	Running bool   `json:"running"`
}

func journal(root, id string) (string, error) {
	if !idPattern.MatchString(id) {
		return "", errors.New("invalid server ID")
	}
	dir := filepath.Join(root, "nodeaevor-crash-journal")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", errors.New("crash journal directory is not private")
	}
	return filepath.Join(dir, id+".json"), nil
}
func read(path string) ([]int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return nil, errors.New("invalid crash journal")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var v []int64
	d := json.NewDecoder(io.LimitReader(f, 4097))
	if err = d.Decode(&v); err != nil {
		return nil, err
	}
	var tail any
	if d.Decode(&tail) != io.EOF || v == nil || len(v) > Limit {
		return nil, errors.New("invalid crash journal record")
	}
	for i, t := range v {
		if t <= 0 || (i > 0 && t < v[i-1]) {
			return nil, errors.New("invalid crash time")
		}
	}
	return v, nil
}
func window(v []int64, now int64) ([]int64, error) {
	out := make([]int64, 0, Limit)
	for _, t := range v {
		if t > now {
			return nil, errors.New("clock regression")
		}
		if t > now-Window {
			out = append(out, t)
		}
	}
	return out, nil
}
func Record(root, id string, at int64) error {
	if at <= 0 {
		return errors.New("invalid crash time")
	}
	mu.Lock()
	defer mu.Unlock()
	p, err := journal(root, id)
	if err != nil {
		return err
	}
	v, err := read(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	v, err = window(v, at)
	if err != nil {
		return err
	}
	if len(v) >= Limit {
		v = v[len(v)-Limit+1:]
	}
	v = append(v, at)
	f, err := os.CreateTemp(filepath.Dir(p), ".crash-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(v); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), p); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(p))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Absence, unreadable history and time regression are unknown, not zero.
func Observe(root, id string, now int64, running bool) (Signal, bool) {
	mu.Lock()
	defer mu.Unlock()
	p, err := journal(root, id)
	if err != nil {
		return Signal{}, false
	}
	v, err := read(p)
	if err != nil {
		return Signal{}, false
	}
	v, err = window(v, now)
	if err != nil {
		return Signal{}, false
	}
	return Signal{ID: id, Count: len(v), Running: running}, true
}
