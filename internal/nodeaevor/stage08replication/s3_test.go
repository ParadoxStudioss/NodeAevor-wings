package stage08replication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeS3 struct {
	mu                                 sync.Mutex
	objects                            map[string][]byte
	corruptStage, failFinal, raceFinal bool
	redirects                          bool
	calls                              int
}

func (f *fakeS3) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if !strings.Contains(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-access/20261215/test-region/s3/aws4_request") || r.Header.Get("x-amz-date") != "20261215T000000Z" {
		w.WriteHeader(403)
		return
	}
	if f.redirects {
		w.Header().Set("Location", "https://invalid.example/")
		w.WriteHeader(307)
		return
	}
	key := r.URL.Path
	staging := strings.Contains(key, ".staging-")
	switch r.Method {
	case http.MethodPut:
		if r.Header.Get("If-None-Match") != "*" || !strings.Contains(r.Header.Get("Authorization"), "if-none-match") {
			w.WriteHeader(400)
			return
		}
		if f.raceFinal && !staging {
			f.objects[key] = []byte("conflicting race object")
		}
		if _, ok := f.objects[key]; ok {
			w.WriteHeader(412)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != r.Header.Get("x-amz-content-sha256") || r.ContentLength != int64(len(data)) {
			w.WriteHeader(400)
			return
		}
		if f.corruptStage && staging {
			data[0] ^= 1
		}
		f.objects[key] = data
		if f.failFinal && !staging {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
	case http.MethodGet:
		if data, ok := f.objects[key]; ok {
			w.Write(data)
		} else {
			w.WriteHeader(404)
		}
	case http.MethodDelete:
		if !staging {
			w.WriteHeader(403)
			return
		}
		delete(f.objects, key)
		w.WriteHeader(204)
	default:
		w.WriteHeader(405)
	}
}
func s3Fixture(t *testing.T) (*S3Destination, *fakeS3) {
	t.Helper()
	f := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	root := t.TempDir()
	os.Chmod(root, 0700)
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d, err := newS3Destination(S3Config{ID: "s3", Endpoint: srv.URL, Region: "test-region", Bucket: "fixture-bucket", Prefix: "tenant-one/vault", SpoolRoot: root, AccessKey: "test-access", SecretKey: "test-secret"}, client, func() time.Time { return time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	return d, f
}
func TestS3RemoteVerifiedPublication(t *testing.T) {
	d, f := s3Fixture(t)
	ctx := context.Background()
	data := []byte("sealed disposable object")
	m := manifest(data)
	src := &memorySource{content: data}
	r, err := Replicate(ctx, m, 1024, src, []Destination{d})
	if err != nil || r[0].State != StateVerified || len(f.objects) != 1 || !bytes.Equal(f.objects[d.key(m)], data) {
		t.Fatal(r, err)
	}
	r, err = Replicate(ctx, m, 1024, src, []Destination{d})
	if err != nil || r[0].State != StateAlreadyVerified || src.opens != 1 {
		t.Fatal(r, err)
	}
	files, _ := os.ReadDir(d.cfg.SpoolRoot)
	if len(files) != 0 {
		t.Fatal("spool was not cleaned")
	}
}
func TestS3CorruptStageAndConditionalConflict(t *testing.T) {
	for _, mode := range []string{"corrupt", "race", "unknown", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			d, f := s3Fixture(t)
			f.corruptStage = mode == "corrupt"
			f.raceFinal = mode == "race"
			f.failFinal = mode == "unknown"
			f.redirects = mode == "redirect"
			data := []byte("sealed")
			m := manifest(data)
			r, err := Replicate(context.Background(), m, 1024, &memorySource{content: data}, []Destination{d})
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "corrupt":
				if r[0].State != StateFailed || len(f.objects) != 0 {
					t.Fatal(r, f.objects)
				}
			case "race":
				if r[0].State != StateUnknown || string(f.objects[d.key(m)]) != "conflicting race object" || len(f.objects) != 2 {
					t.Fatal(r, f.objects)
				}
			case "unknown":
				if r[0].State != StateUnknown || !bytes.Equal(f.objects[d.key(m)], data) || len(f.objects) != 2 {
					t.Fatal(r, f.objects)
				}
			case "redirect":
				if r[0].State != StateUnknown || f.calls != 1 {
					t.Fatal(r, f.calls)
				}
			}
		})
	}
}
func TestS3InvalidConfigAndSize(t *testing.T) {
	d, _ := s3Fixture(t)
	for _, endpoint := range []string{"http://example.test", "https://user:pass@example.test", "https://example.test/other", "https://example.test?q=1"} {
		cfg := d.cfg
		cfg.Endpoint = endpoint
		if _, err := newS3Destination(cfg, d.client, d.now); err == nil {
			t.Fatal("bad endpoint accepted")
		}
	}
	m := manifest([]byte("x"))
	m.Size = maxS3SinglePut + 1
	if _, err := d.Begin(context.Background(), m); err == nil {
		t.Fatal("oversized PUT accepted")
	}
}
