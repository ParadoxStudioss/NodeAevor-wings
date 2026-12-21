package stage08replication

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const maxS3SinglePut = int64(5) << 30

var s3Part = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
var s3Bucket = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
var emptySHA = fmt.Sprintf("%x", sha256.Sum256(nil))

type S3Config struct {
	ID, Endpoint, Region, Bucket, Prefix, SpoolRoot string
	AccessKey, SecretKey, SessionToken              string
}

// S3Destination implements HTTPS path-style S3 with SigV4 and conditional PutObject.
// Config is operator-owned. The service must support conditional writes, and the
// bucket policy must deny other actors permission to overwrite/delete final objects.
// Single PUT only; larger artifacts fail closed. No URL redirects or ambient proxy.
type S3Destination struct {
	cfg      S3Config
	endpoint *url.URL
	client   *http.Client
	now      func() time.Time
}

func NewS3Destination(cfg S3Config) (*S3Destination, error) {
	transport := &http.Transport{MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second
	client := &http.Client{Transport: transport, Timeout: 15 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return newS3Destination(cfg, client, time.Now)
}
func newS3Destination(cfg S3Config, client *http.Client, now func() time.Time) (*S3Destination, error) {
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") {
		return nil, ErrInvalidRequest
	}
	if !validID.MatchString(cfg.ID) || !s3Part.MatchString(cfg.Region) || !s3Bucket.MatchString(cfg.Bucket) || cfg.AccessKey == "" || cfg.SecretKey == "" || strings.ContainsAny(cfg.AccessKey+cfg.SecretKey+cfg.SessionToken, "\r\n") || client == nil || now == nil {
		return nil, ErrInvalidRequest
	}
	if cfg.Prefix != "" {
		for _, part := range strings.Split(cfg.Prefix, "/") {
			if !s3Part.MatchString(part) || part == "." || part == ".." {
				return nil, ErrInvalidRequest
			}
		}
	}
	// Reuse the trusted-root validation of the local adapter for private spool files.
	if _, err = NewLocalDestination(cfg.ID, cfg.SpoolRoot); err != nil {
		return nil, err
	}
	endpoint.Path = ""
	return &S3Destination{cfg, endpoint, client, now}, nil
}
func (d *S3Destination) ID() string { return d.cfg.ID }
func (d *S3Destination) key(m Manifest) string {
	prefix := d.cfg.Prefix
	if prefix != "" {
		prefix += "/"
	}
	return "/" + d.cfg.Bucket + "/" + prefix + m.ArtifactID + ".sealed"
}
func mac(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(value))
	return h.Sum(nil)
}
func (d *S3Destination) request(ctx context.Context, method, key, payload string, body io.Reader, length int64, exclusive bool) (*http.Response, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	u := *d.endpoint
	u.Path = key
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	if body != nil {
		req.ContentLength = length
	}
	stamp := d.now().UTC()
	date := stamp.Format("20060102")
	timestamp := stamp.Format("20060102T150405Z")
	req.Header.Set("x-amz-date", timestamp)
	req.Header.Set("x-amz-content-sha256", payload)
	headers := map[string]string{"host": u.Host, "x-amz-date": timestamp, "x-amz-content-sha256": payload}
	if d.cfg.SessionToken != "" {
		req.Header.Set("x-amz-security-token", d.cfg.SessionToken)
		headers["x-amz-security-token"] = d.cfg.SessionToken
	}
	if exclusive {
		req.Header.Set("If-None-Match", "*")
		headers["if-none-match"] = "*"
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, name := range names {
		canonicalHeaders.WriteString(name + ":" + headers[name] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := method + "\n" + u.EscapedPath() + "\n\n" + canonicalHeaders.String() + "\n" + signed + "\n" + payload
	scope := date + "/" + d.cfg.Region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + fmt.Sprintf("%x", sha256.Sum256([]byte(canonical)))
	kDate := mac([]byte("AWS4"+d.cfg.SecretKey), date)
	kRegion := mac(kDate, d.cfg.Region)
	kService := mac(kRegion, "s3")
	kSigning := mac(kService, "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+d.cfg.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac(kSigning, toSign)))
	response, err := d.client.Do(req)
	if err != nil {
		return nil, errors.New("S3 request outcome unavailable")
	}
	return response, nil
}
func (d *S3Destination) Inspect(ctx context.Context, m Manifest) (Inspection, error) {
	if !validID.MatchString(m.ArtifactID) || m.Size <= 0 || m.Size > maxS3SinglePut {
		return 0, ErrInvalidRequest
	}
	res, err := d.request(ctx, http.MethodGet, d.key(m), emptySHA, nil, 0, false)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotFound:
		return Absent, nil
	case http.StatusOK:
	default:
		return 0, fmt.Errorf("S3 inspection HTTP %d", res.StatusCode)
	}
	if res.ContentLength >= 0 && res.ContentLength != m.Size {
		return Conflicting, nil
	}
	if err = copyVerified(ctx, m, res.Body, io.Discard); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return Conflicting, nil
	}
	return Matching, nil
}
func (d *S3Destination) Begin(ctx context.Context, m Manifest) (Stage, error) {
	if ctx.Err() != nil || !validID.MatchString(m.ArtifactID) || m.Size <= 0 || m.Size > maxS3SinglePut {
		return nil, ErrInvalidRequest
	}
	random := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(d.cfg.SpoolRoot, ".s3-replica-")
	if err != nil {
		return nil, err
	}
	return &s3Stage{destination: d, manifest: m, file: f, tempKey: d.key(m) + ".staging-" + hex.EncodeToString(random)}, nil
}

type s3Stage struct {
	destination                    *S3Destination
	manifest                       Manifest
	file                           *os.File
	tempKey                        string
	written                        int64
	uploaded, attempted, published bool
}

func (s *s3Stage) Write(b []byte) (int, error) {
	if s.file == nil || s.attempted || int64(len(b)) > s.manifest.Size-s.written {
		return 0, ErrInvalidRequest
	}
	n, err := s.file.Write(b)
	s.written += int64(n)
	return n, err
}
func (s *s3Stage) removeSpool() {
	if s.file != nil {
		name := s.file.Name()
		s.file.Close()
		os.Remove(name)
		s.file = nil
	}
}
func (s *s3Stage) Seal(ctx context.Context) error {
	if s.file == nil || s.attempted || s.written != s.manifest.Size {
		return ErrInvalidRequest
	}
	defer s.removeSpool()
	if err := s.file.Sync(); err != nil {
		return err
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := copyVerified(ctx, s.manifest, s.file, io.Discard); err != nil {
		return err
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	s.attempted = true
	res, err := s.destination.request(ctx, http.MethodPut, s.tempKey, hex.EncodeToString(s.manifest.SHA256[:]), s.file, s.manifest.Size, true)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		// A precondition failure proves this staging key was not created by us.
		if res.StatusCode == http.StatusPreconditionFailed {
			s.attempted = false
		}
		return fmt.Errorf("S3 staging HTTP %d", res.StatusCode)
	}
	s.uploaded = true
	return nil
}
func (s *s3Stage) OpenVerifiedCandidate(ctx context.Context) (io.ReadCloser, error) {
	if !s.uploaded || s.published {
		return nil, ErrInvalidRequest
	}
	res, err := s.destination.request(ctx, http.MethodGet, s.tempKey, emptySHA, nil, 0, false)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK || (res.ContentLength >= 0 && res.ContentLength != s.manifest.Size) {
		res.Body.Close()
		return nil, ErrIntegrity
	}
	return res.Body, nil
}
func (s *s3Stage) Publish(ctx context.Context) error {
	if !s.uploaded || s.published {
		return ErrInvalidRequest
	}
	reader, err := s.OpenVerifiedCandidate(ctx)
	if err != nil {
		return err
	}
	defer reader.Close()
	res, err := s.destination.request(ctx, http.MethodPut, s.destination.key(s.manifest), hex.EncodeToString(s.manifest.SHA256[:]), reader, s.manifest.Size, true)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("S3 publication HTTP %d", res.StatusCode)
	}
	s.published = true
	return s.removeRemoteStaging(ctx)
}
func (s *s3Stage) removeRemoteStaging(ctx context.Context) error {
	res, err := s.destination.request(ctx, http.MethodDelete, s.tempKey, emptySHA, nil, 0, false)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotFound {
		return fmt.Errorf("S3 staging cleanup HTTP %d", res.StatusCode)
	}
	s.uploaded = false
	s.attempted = false
	return nil
}
func (s *s3Stage) Abort(ctx context.Context) error {
	s.removeSpool()
	if s.published {
		return ErrInvalidRequest
	}
	if !s.attempted {
		return nil
	}
	return s.removeRemoteStaging(ctx)
}

// Keep imports and path requirements explicit; no user-supplied filesystem destination is used.
var _ Destination = (*S3Destination)(nil)
var _ Stage = (*s3Stage)(nil)
