package stage08replication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
)

var failure = errors.New("synthetic private provider failure")

type memorySource struct {
	content []byte
	fail    bool
	opens   int
}

func (s *memorySource) Open(_ context.Context, _ Manifest) (io.ReadCloser, error) {
	s.opens++
	if s.fail {
		return nil, failure
	}
	return io.NopCloser(bytes.NewReader(s.content)), nil
}

type memoryDestination struct {
	id                                                                                                                                    string
	committed                                                                                                                             []byte
	staging                                                                                                                               *memoryStage
	failInspect, failBegin, failWrite, failSeal, failReadback, corruptReadback, failPublish, commitThenError, failAbort, corruptCommitted bool
	inspectCount, begins, publishes, aborts                                                                                               int
	cancelOnWrite                                                                                                                         context.CancelFunc
}

func (d *memoryDestination) ID() string { return d.id }
func (d *memoryDestination) Inspect(_ context.Context, m Manifest) (Inspection, error) {
	d.inspectCount++
	if d.failInspect {
		return 0, failure
	}
	if d.committed == nil {
		return Absent, nil
	}
	if int64(len(d.committed)) == m.Size && sha256.Sum256(d.committed) == m.SHA256 {
		return Matching, nil
	}
	return Conflicting, nil
}
func (d *memoryDestination) Begin(_ context.Context, _ Manifest) (Stage, error) {
	d.begins++
	if d.failBegin {
		return nil, failure
	}
	d.staging = &memoryStage{dest: d}
	return d.staging, nil
}

type memoryStage struct {
	dest   *memoryDestination
	buf    bytes.Buffer
	sealed bool
}

func (s *memoryStage) Write(p []byte) (int, error) {
	if s.dest.failWrite {
		return 0, failure
	}
	n, e := s.buf.Write(p)
	if s.dest.cancelOnWrite != nil {
		s.dest.cancelOnWrite()
	}
	return n, e
}
func (s *memoryStage) Seal(_ context.Context) error {
	if s.dest.failSeal {
		return failure
	}
	s.sealed = true
	return nil
}
func (s *memoryStage) OpenVerifiedCandidate(_ context.Context) (io.ReadCloser, error) {
	if s.dest.failReadback || !s.sealed {
		return nil, failure
	}
	data := append([]byte(nil), s.buf.Bytes()...)
	if s.dest.corruptReadback {
		data[0] ^= 1
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}
func (s *memoryStage) Publish(_ context.Context) error {
	d := s.dest
	d.publishes++
	if d.failPublish || d.committed != nil || !s.sealed {
		return failure
	}
	d.committed = append([]byte(nil), s.buf.Bytes()...)
	if d.corruptCommitted {
		d.committed[0] ^= 1
	}
	if d.commitThenError {
		return failure
	}
	return nil
}
func (s *memoryStage) Abort(_ context.Context) error {
	s.dest.aborts++
	if s.dest.failAbort {
		return failure
	}
	s.buf.Reset()
	return nil
}

func manifest(data []byte) Manifest {
	return Manifest{ArtifactID: "backup-1", Size: int64(len(data)), SHA256: sha256.Sum256(data)}
}
func TestReplicateSuccessAndReplay(t *testing.T) {
	data := []byte("sealed archive fixture")
	m := manifest(data)
	src := &memorySource{content: data}
	a := &memoryDestination{id: "local"}
	b := &memoryDestination{id: "replica"}
	r, err := Replicate(context.Background(), m, 1024, src, []Destination{a, b})
	if err != nil || len(r) != 2 || r[0].State != StateVerified || r[1].State != StateVerified {
		t.Fatalf("bad receipts: %+v %v", r, err)
	}
	if !bytes.Equal(a.committed, data) || !bytes.Equal(b.committed, data) || a.inspectCount != 2 || b.inspectCount != 2 {
		t.Fatal("independent read-back missing")
	}
	r, err = Replicate(context.Background(), m, 1024, src, []Destination{a, b})
	if err != nil || r[0].State != StateAlreadyVerified || r[1].State != StateAlreadyVerified || src.opens != 2 || a.publishes != 1 || b.publishes != 1 {
		t.Fatal("replay duplicated publication")
	}
}
func TestInvalidRequestsFailBeforeEffects(t *testing.T) {
	data := []byte("sealed")
	m := manifest(data)
	src := &memorySource{content: data}
	d := &memoryDestination{id: "local"}
	cases := []struct {
		name string
		m    Manifest
		max  int64
		ds   []Destination
	}{
		{"zero", Manifest{ArtifactID: "x"}, 100, []Destination{d}},
		{"over quota", m, 1, []Destination{d}},
		{"bad id", Manifest{ArtifactID: "../escape", Size: 1}, 100, []Destination{d}},
		{"overflow", Manifest{ArtifactID: "x", Size: 1<<63 - 1}, 1<<63 - 1, []Destination{d}},
		{"empty", m, 100, nil},
		{"duplicate", m, 100, []Destination{d, d}},
		{"bad destination", m, 100, []Destination{&memoryDestination{id: "https://internal"}}},
		{"nil destination", m, 100, []Destination{nil}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, e := Replicate(context.Background(), c.m, c.max, src, c.ds)
			if !errors.Is(e, ErrInvalidRequest) || r != nil {
				t.Fatalf("accepted invalid request: %v %v", r, e)
			}
		})
	}
	if src.opens != 0 || d.inspectCount != 0 {
		t.Fatal("invalid request caused effects")
	}
}
func TestFailuresNeverPublishUnverifiedBytes(t *testing.T) {
	data := []byte("sealed archive fixture")
	m := manifest(data)
	cases := []struct {
		name      string
		content   []byte
		configure func(*memoryDestination)
		state     State
		cleanup   bool
		aborts    int
	}{
		{"truncated", data[:4], func(*memoryDestination) {}, StateFailed, false, 1},
		{"oversized", append(append([]byte(nil), data...), 1), func(*memoryDestination) {}, StateFailed, false, 1},
		{"wrong digest", bytes.Repeat([]byte{1}, len(data)), func(*memoryDestination) {}, StateFailed, false, 1},
		{"write failure", data, func(d *memoryDestination) { d.failWrite = true }, StateFailed, false, 1},
		{"seal failure", data, func(d *memoryDestination) { d.failSeal = true }, StateFailed, false, 1},
		{"readback failure", data, func(d *memoryDestination) { d.failReadback = true }, StateFailed, false, 1},
		{"corrupted readback", data, func(d *memoryDestination) { d.corruptReadback = true }, StateFailed, false, 1},
		{"abort failure", data, func(d *memoryDestination) { d.failSeal = true; d.failAbort = true }, StateFailed, true, 1},
		{"begin unknown", data, func(d *memoryDestination) { d.failBegin = true }, StateUnknown, true, 0},
		{"inspect unknown", data, func(d *memoryDestination) { d.failInspect = true }, StateUnknown, false, 0},
		{"existing conflict", data, func(d *memoryDestination) { d.committed = []byte("different") }, StateConflict, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &memoryDestination{id: "replica"}
			c.configure(d)
			original := append([]byte(nil), d.committed...)
			r, e := Replicate(context.Background(), m, 1024, &memorySource{content: c.content}, []Destination{d})
			if e != nil || len(r) != 1 || r[0].State != c.state || r[0].CleanupRequired != c.cleanup || d.aborts != c.aborts || d.publishes != 0 || !bytes.Equal(original, d.committed) {
				t.Fatalf("unexpected result: %+v err=%v aborts=%d publishes=%d", r, e, d.aborts, d.publishes)
			}
		})
	}
}
func TestUncertainPublishPreservesStaging(t *testing.T) {
	data := []byte("sealed")
	m := manifest(data)
	for _, c := range []struct {
		name      string
		configure func(*memoryDestination)
	}{
		{"publish failed", func(d *memoryDestination) { d.failPublish = true }},
		{"response lost", func(d *memoryDestination) { d.commitThenError = true }},
		{"post publish corruption", func(d *memoryDestination) { d.corruptCommitted = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &memoryDestination{id: "replica"}
			c.configure(d)
			r, e := Replicate(context.Background(), m, 100, &memorySource{content: data}, []Destination{d})
			if e != nil || r[0].State != StateUnknown || !r[0].CleanupRequired || d.publishes != 1 || d.aborts != 0 || d.staging.buf.Len() != len(data) {
				t.Fatalf("uncertain outcome destroyed or claimed success: %+v %v", r, e)
			}
		})
	}
}
func TestMultiDestinationPartialFailure(t *testing.T) {
	data := []byte("sealed")
	m := manifest(data)
	a := &memoryDestination{id: "one"}
	b := &memoryDestination{id: "two", failSeal: true}
	c := &memoryDestination{id: "three"}
	r, e := Replicate(context.Background(), m, 100, &memorySource{content: data}, []Destination{a, b, c})
	if e != nil || r[0].State != StateVerified || r[1].State != StateFailed || r[2].State != StateVerified || !bytes.Equal(a.committed, data) || !bytes.Equal(c.committed, data) || b.committed != nil {
		t.Fatalf("partial replication incorrect: %+v %v", r, e)
	}
}
func TestCancellationPreventsPublication(t *testing.T) {
	data := []byte("sealed")
	m := manifest(data)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &memoryDestination{id: "one", cancelOnWrite: cancel}
	b := &memoryDestination{id: "two"}
	r, e := Replicate(ctx, m, 100, &memorySource{content: data}, []Destination{a, b})
	if e != nil || r[0].State != StateCancelled || r[1].State != StateCancelled || a.publishes != 0 || a.aborts != 1 || b.inspectCount != 0 {
		t.Fatalf("cancellation not honored: %+v %v", r, e)
	}
}
func TestSourceUnavailable(t *testing.T) {
	d := &memoryDestination{id: "local"}
	r, e := Replicate(context.Background(), manifest([]byte("sealed")), 100, &memorySource{fail: true}, []Destination{d})
	if e != nil || r[0].State != StateFailed || d.begins != 0 {
		t.Fatalf("source failure not safe: %+v %v", r, e)
	}
}
