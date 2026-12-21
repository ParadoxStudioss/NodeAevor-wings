// Package stage08replication provides a dependency-free staging coordinator for
// sealed backup bytes. It neither decrypts archives nor implements a provider.
// A trusted vault must resolve tenant-scoped immutable artifact references,
// authenticate the manifest and supply the source and destination adapters.
package stage08replication

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"regexp"
	"time"
)

const MaxDestinations = 8

var (
	validID           = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	ErrInvalidRequest = errors.New("invalid replication request")
	ErrIntegrity      = errors.New("sealed artifact integrity mismatch")
)

// Manifest describes already sealed bytes, not plaintext. It MUST be obtained
// from the authenticated vault manifest, never accepted as a customer claim.
type Manifest struct {
	ArtifactID string
	Size       int64
	SHA256     [sha256.Size]byte
}

// Source opens the immutable, authenticated artifact, scoped by the caller.
// Implementations must honor context cancellation during blocking I/O.
type Source interface {
	Open(context.Context, Manifest) (io.ReadCloser, error)
}

type Inspection uint8

const (
	Absent Inspection = iota + 1
	Matching
	Conflicting
)

// Destination names and adapters must be selected by trusted operator config,
// not by a user-submitted address or path. Inspect must independently verify
// committed byte count and hash; an object name or a provider ETag is not proof.
type Destination interface {
	ID() string
	Inspect(context.Context, Manifest) (Inspection, error)
	Begin(context.Context, Manifest) (Stage, error)
}

// Stage is a private, non-visible temporary object. OpenVerifiedCandidate must
// read the bytes stored at the destination, not a local input/cache. Publish
// must enforce exclusive, conditional creation and immutable publication.
// On any publish error its outcome is uncertain; preserve staging for operator
// reconciliation. Abort must remove only the private temporary object and must
// never remove a committed artifact. Adapters must bound I/O and cleanup.
type Stage interface {
	io.Writer
	Seal(context.Context) error
	OpenVerifiedCandidate(context.Context) (io.ReadCloser, error)
	Publish(context.Context) error
	Abort(context.Context) error
}

type State string

const (
	StateVerified        State = "verified"
	StateAlreadyVerified State = "already_verified"
	StateConflict        State = "conflict"
	StateFailed          State = "failed"
	StateUnknown         State = "unknown_reconcile"
	StateCancelled       State = "cancelled"
)

// Receipt has no raw provider errors, addresses or credentials. Persistence,
// auditing, authorization and retries are the enclosing vault's responsibility.
type Receipt struct {
	Destination     string
	State           State
	CleanupRequired bool
}

// Replicate performs independent destination attempts sequentially, with one
// bounded-size stream per attempt. A failed replica never deletes the source or
// previously committed replicas. A successful publish is independently inspected
// before it is reported verified. The maxBytes quota is operator policy.
func Replicate(ctx context.Context, manifest Manifest, maxBytes int64, source Source, destinations []Destination) ([]Receipt, error) {
	// The size+1 read below must not overflow int64.
	if ctx == nil || !validID.MatchString(manifest.ArtifactID) || manifest.Size <= 0 || maxBytes <= 0 || manifest.Size > maxBytes || manifest.Size == 1<<63-1 || source == nil || len(destinations) == 0 || len(destinations) > MaxDestinations {
		return nil, ErrInvalidRequest
	}
	ids := make([]string, len(destinations))
	seen := make(map[string]bool, len(destinations))
	for i, dest := range destinations {
		if dest == nil {
			return nil, ErrInvalidRequest
		}
		id := dest.ID()
		if !validID.MatchString(id) || seen[id] {
			return nil, ErrInvalidRequest
		}
		seen[id], ids[i] = true, id
	}

	receipts := make([]Receipt, 0, len(destinations))
	for i, dest := range destinations {
		receipts = append(receipts, replicateOne(ctx, manifest, source, dest, ids[i]))
	}
	return receipts, nil
}

func replicateOne(ctx context.Context, m Manifest, source Source, dest Destination, id string) Receipt {
	r := Receipt{Destination: id, State: StateFailed}
	if ctx.Err() != nil {
		r.State = StateCancelled
		return r
	}
	inspection, err := dest.Inspect(ctx, m)
	if err != nil {
		r.State = StateUnknown
		return r
	}
	switch inspection {
	case Matching:
		r.State = StateAlreadyVerified
		return r
	case Conflicting:
		r.State = StateConflict
		return r
	case Absent:
	default:
		r.State = StateUnknown
		return r
	}

	reader, err := source.Open(ctx, m)
	if err != nil || reader == nil {
		return r
	}
	readerClosed := false
	defer func() {
		if !readerClosed {
			_ = reader.Close()
		}
	}()
	stage, err := dest.Begin(ctx, m)
	if err != nil || stage == nil {
		// An error creating staging may leave an orphan at the provider.
		r.State, r.CleanupRequired = StateUnknown, true
		return r
	}
	abort := func() Receipt {
		if ctx.Err() != nil {
			r.State = StateCancelled
		}
		// The adapter owns a bounded cleanup operation, even after cancellation.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if err := stage.Abort(cleanupCtx); err != nil {
			r.CleanupRequired = true
		}
		return r
	}
	if err := copyVerified(ctx, m, reader, stage); err != nil {
		return abort()
	}
	closeErr := reader.Close()
	readerClosed = true
	if closeErr != nil {
		return abort()
	}
	if err := stage.Seal(ctx); err != nil {
		return abort()
	}
	candidate, err := stage.OpenVerifiedCandidate(ctx)
	if err != nil || candidate == nil {
		return abort()
	}
	verified := copyVerified(ctx, m, candidate, io.Discard)
	closed := candidate.Close()
	if verified != nil || closed != nil || ctx.Err() != nil {
		return abort()
	}
	if err := stage.Publish(ctx); err != nil {
		// Do NOT retry, abort or delete after an uncertain publish result.
		r.State, r.CleanupRequired = StateUnknown, true
		return r
	}
	inspection, err = dest.Inspect(ctx, m)
	if err != nil || inspection != Matching {
		r.State, r.CleanupRequired = StateUnknown, true
		return r
	}
	r.State = StateVerified
	return r
}

// copyVerified hashes while streaming. The caller must not make any bytes
// visible until this check AND an independent destination read-back succeed.
// Read at most expected+1; the extra byte detects oversized sources and is
// deliberately never written into staging. No whole-artifact buffering.
func copyVerified(ctx context.Context, m Manifest, source io.Reader, destination io.Writer) error {
	h := sha256.New()
	r := &contextReader{ctx: ctx, r: source}
	n, err := io.CopyN(io.MultiWriter(destination, h), r, m.Size)
	if err != nil || n != m.Size {
		return ErrIntegrity
	}
	var extra [1]byte
	nExtra, err := io.ReadFull(r, extra[:])
	if nExtra != 0 || err != io.EOF {
		return ErrIntegrity
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), m.SHA256[:]) != 1 {
		return ErrIntegrity
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
