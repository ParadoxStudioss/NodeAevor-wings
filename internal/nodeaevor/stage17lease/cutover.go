package stage17lease

// Live cutover is deliberately separate from snapshot preparation. A durable
// active marker is never cleared by the snapshot-only reconciliation endpoint.
import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"time"
)

// Cutover binds a private operator-staged tree to an exact stopped-volume backup.
// All digests are computed with the same inventory algorithm as Capture.
type Cutover struct {
	Server      string        `json:"server_uuid"`
	Attempt     string        `json:"attempt"`
	Plan        string        `json:"plan_digest"`
	Preparation string        `json:"preparation"`
	Before      string        `json:"before"`
	After       string        `json:"after"`
	Game        string        `json:"game"`
	Image       string        `json:"image"`
	ConfigSHA   string        `json:"configuration_sha256"`
	Runtime     *RuntimePatch `json:"runtime_patch,omitempty"`
	TargetSHA   string        `json:"target_configuration_sha256,omitempty"`
	Phase       string        `json:"phase"`
	Observed    int64         `json:"observed_at"`
}

var gameVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}$`)
var immutableImage = regexp.MustCompile(`^[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}$`)

func (r Cutover) valid() bool {
	if r.Runtime != nil {
		if !r.Runtime.Valid() || !digestPattern.MatchString(r.TargetSHA) || r.TargetSHA == r.ConfigSHA {
			return false
		}
	} else if r.TargetSHA != "" {
		return false
	}
	if !gameVersion.MatchString(r.Game) || !immutableImage.MatchString(r.Image) || !digestPattern.MatchString(r.ConfigSHA) {
		return false
	}
	if !uuidPattern.MatchString(r.Server) || !attemptPattern.MatchString(r.Attempt) || !attemptPattern.MatchString(r.Preparation) || !digestPattern.MatchString(r.Plan) || !digestPattern.MatchString(r.Before) || !digestPattern.MatchString(r.After) || r.Attempt == r.Preparation || r.Observed <= 0 {
		return false
	}
	if r.Before == r.After && (r.Runtime == nil || r.Runtime.PreviousGame != r.Game || r.Runtime.PreviousImage == r.Image) {
		return false
	}
	if r.Runtime != nil {
		matched := false
		for _, v := range r.Runtime.Variables {
			if v.Before == r.Runtime.PreviousGame && v.After == r.Game {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	switch r.Phase {
	case "reserved", "swap_pending", "candidate_active", "booting", "review_required", "healthy", "rollback_pending", "rolled_back", "aborted":
		return true
	}
	return false
}
func liveDir(root, server string, create bool) (string, error) {
	if !uuidPattern.MatchString(server) || !filepath.IsAbs(root) {
		return "", errors.New("invalid live journal identity")
	}
	base := filepath.Join(root, "nodeaevor-minecraft-live")
	dir := filepath.Join(base, server)
	for _, p := range []string{base, dir} {
		if create {
			if e := privateDirectory(p); e != nil {
				return "", e
			}
		} else {
			st, e := os.Lstat(p)
			if e != nil {
				return "", e
			}
			if !st.IsDir() || st.Mode().Perm() != 0700 {
				return "", errors.New("unsafe live journal directory")
			}
		}
	}
	return dir, nil
}
func readCutover(path string) (Cutover, error) {
	var r Cutover
	st, e := os.Lstat(path)
	if e != nil {
		return r, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 4096 {
		return r, errors.New("unsafe live journal")
	}
	f, e := openRegular(path, st)
	if e != nil {
		return r, e
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil {
		return r, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF || !r.valid() {
		return r, errors.New("invalid live journal")
	}
	return r, nil
}
func LiveActive(root, server string) (Cutover, error) {
	dir, e := liveDir(root, server, false)
	if e != nil {
		return Cutover{}, e
	}
	r, e := readCutover(filepath.Join(dir, "active.json"))
	if e == nil && r.Server != server {
		return Cutover{}, errors.New("live journal scope mismatch")
	}
	return r, e
}
func LiveStatus(root, server, attempt string) (Cutover, error) {
	if !attemptPattern.MatchString(attempt) {
		return Cutover{}, errors.New("invalid attempt")
	}
	r, e := LiveActive(root, server)
	if e == nil && r.Attempt == attempt {
		return r, nil
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return Cutover{}, e
	}
	dir, e := liveDir(root, server, false)
	if e != nil {
		return Cutover{}, e
	}
	r, e = readCutover(filepath.Join(dir, attempt+".json"))
	if e == nil && (r.Server != server || r.Attempt != attempt) {
		return Cutover{}, errors.New("live receipt scope mismatch")
	}
	return r, e
}
func writeCutover(path string, r Cutover, exclusive bool) error {
	if !r.valid() {
		return errors.New("invalid cutover receipt")
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".live-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = json.NewEncoder(f).Encode(r); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if exclusive {
		e = os.Link(f.Name(), path)
	} else {
		e = os.Rename(f.Name(), path)
	}
	if e != nil {
		return e
	}
	return syncDir(dir)
}
func BeginLive(root string, r Cutover) error {
	if r.Phase != "reserved" || !r.valid() {
		return errors.New("invalid reservation")
	}
	if _, e := Active(root, r.Server); !errors.Is(e, os.ErrNotExist) {
		return errors.New("snapshot preparation still reserved")
	}
	dir, e := liveDir(root, r.Server, true)
	if e != nil {
		return e
	}
	if _, e = os.Lstat(filepath.Join(dir, r.Attempt+".json")); !errors.Is(e, os.ErrNotExist) {
		return errors.New("attempt already used")
	}
	return writeCutover(filepath.Join(dir, "active.json"), r, true)
}
func sameCutover(a, b Cutover) bool {
	return a.Server == b.Server && a.Attempt == b.Attempt && a.Plan == b.Plan && a.Preparation == b.Preparation && a.Before == b.Before && a.After == b.After && a.Game == b.Game && a.Image == b.Image && a.ConfigSHA == b.ConfigSHA && a.TargetSHA == b.TargetSHA && reflect.DeepEqual(a.Runtime, b.Runtime)
}
func advance(root string, r *Cutover, phase string) error {
	old, e := LiveActive(root, r.Server)
	if e != nil {
		return e
	}
	if !sameCutover(old, *r) || old.Phase != r.Phase {
		return errors.New("cutover owner/phase changed")
	}
	next := *r
	next.Phase = phase
	next.Observed = time.Now().Unix()
	dir, e := liveDir(root, r.Server, false)
	if e != nil {
		return e
	}
	if e = writeCutover(filepath.Join(dir, "active.json"), next, false); e != nil {
		return e
	}
	*r = next
	return nil
}
func FinishLive(root string, r Cutover, committed ...bool) error {
	if r.Runtime != nil && r.Phase == "healthy" && (len(committed) != 1 || !committed[0]) {
		return errors.New("authoritative runtime commit required")
	}
	if r.Phase != "healthy" && r.Phase != "rolled_back" && r.Phase != "aborted" {
		return errors.New("nonterminal cutover")
	}
	old, e := LiveActive(root, r.Server)
	if e != nil || !sameCutover(old, r) || old.Phase != r.Phase {
		return errors.New("cutover marker mismatch")
	}
	dir, e := liveDir(root, r.Server, false)
	if e != nil {
		return e
	}
	p := filepath.Join(dir, r.Attempt+".json")
	if e = writeCutover(p, r, true); e != nil {
		existing, readErr := readCutover(p)
		if readErr != nil || !reflect.DeepEqual(existing, r) {
			return e
		}
	}
	if e = os.Remove(filepath.Join(dir, "active.json")); e != nil {
		return e
	}
	return syncDir(dir)
}

// Inventory can be used by a trusted operator to calculate the exact staged
// inventory. It includes mode, uid, gid, timestamps and file hashes.
func InventorySize(ctx context.Context, path string, limit int64) (int64, error) {
	if limit <= 0 || limit > MaxSnapshotBytes {
		limit = MaxSnapshotBytes
	}
	rows, e := scan(ctx, path, nil, limit)
	if e != nil {
		return 0, e
	}
	var total int64
	for _, r := range rows {
		total += r.Size
	}
	return total, nil
}

func Inventory(ctx context.Context, path string) (string, error) {
	rows, e := scan(ctx, path, nil, MaxSnapshotBytes)
	if e != nil {
		return "", e
	}
	return inventoryHash(rows)
}

// StagedPath is derived from server and attempt IDs, not request-supplied paths.
// The staging parent is private and outside every customer's volume.
func StagedPath(data, server, attempt string) (string, error) {
	if !filepath.IsAbs(data) || !uuidPattern.MatchString(server) || !attemptPattern.MatchString(attempt) {
		return "", errors.New("invalid stage identity")
	}
	p := filepath.Join(data, ".nodeaevor-minecraft-stage", server, attempt)
	for _, d := range []string{filepath.Dir(filepath.Dir(p)), filepath.Dir(p), p} {
		st, e := os.Lstat(d)
		if e != nil {
			return "", e
		}
		owner, se := stat(st)
		if se != nil || owner.Uid != uint32(os.Geteuid()) || !st.IsDir() || st.Mode().Perm() != 0700 {
			return "", errors.New("staging parents must be private")
		}
	}
	return filepath.Join(p, "candidate"), nil
}

// CutoverOps must be provided only by the Wings maintenance lease owner. Stop
// verifies actual Docker state, Boot starts the current unchanged configuration,
// and Health observes the exact expected Minecraft version, never a cached state.
var ErrUnsafeRollback = errors.New("automatic rollback unsafe; operator review required")

type CutoverOps struct {
	Stop     func(context.Context) error
	Boot     func(context.Context) error
	Health   func(context.Context) error
	Exchange func(string, string) error
}

func verifyPair(ctx context.Context, live, stage, a, b string) error {
	l, e := Inventory(ctx, live)
	if e != nil || l != a {
		return errors.New("live inventory mismatch")
	}
	s, e := Inventory(ctx, stage)
	if e != nil || s != b {
		return errors.New("staged inventory mismatch")
	}
	return nil
}
func verifyRootPair(live, stage string) error {
	a, e := os.Lstat(live)
	if e != nil || !a.IsDir() {
		return errors.New("live root unavailable")
	}
	b, e := os.Lstat(stage)
	if e != nil || !b.IsDir() {
		return errors.New("candidate root unavailable")
	}
	sa, e := stat(a)
	if e != nil {
		return e
	}
	sb, e := stat(b)
	if e != nil {
		return e
	}
	if sa.Dev != sb.Dev || sa.Uid != sb.Uid || sa.Gid != sb.Gid || a.Mode() != b.Mode() {
		return errors.New("candidate root filesystem or ownership mismatch")
	}
	return nil
}
func backupFor(ctx context.Context, root string, r Cutover) error {
	p, e := JobReceipt(root, r.Server, r.Preparation)
	if e != nil || p.Plan != r.Plan || p.InventorySHA256 != r.Before {
		return errors.New("matching verified preparation required")
	}
	return VerifyStoredArchive(ctx, filepath.Join(root, "nodeaevor-minecraft-prepare", r.Server, r.Preparation), p)
}

// RunCutover keeps the original stopped volume in the private staging directory.
// Any error after the first write-ahead swap marker retains the live reservation.
// A failed boot is rolled back only after authoritative stop; the failed world
// is retained for review. The previous binary is never started automatically.
func RunCutover(ctx context.Context, root, live, stage string, r *Cutover, ops CutoverOps) error {
	if r.Phase != "reserved" || ops.Stop == nil || ops.Boot == nil || ops.Health == nil || ops.Exchange == nil {
		return errors.New("invalid cutover operation")
	}
	if e := ops.Stop(ctx); e != nil {
		return e
	}
	if e := backupFor(ctx, root, *r); e != nil {
		return e
	}
	if e := verifyRootPair(live, stage); e != nil {
		return e
	}
	if e := verifyPair(ctx, live, stage, r.Before, r.After); e != nil {
		return e
	}
	if r.Before != r.After {
		if e := advance(root, r, "swap_pending"); e != nil {
			return e
		}
		if e := ops.Exchange(live, stage); e != nil {
			return e
		}
		if e := syncDir(filepath.Dir(live)); e != nil {
			return e
		}
		if e := syncDir(filepath.Dir(stage)); e != nil {
			return e
		}
		if e := verifyPair(ctx, live, stage, r.After, r.Before); e != nil {
			return e
		}
	}
	if e := advance(root, r, "candidate_active"); e != nil {
		return e
	}
	if e := advance(root, r, "booting"); e != nil {
		return e
	}
	if e := ops.Boot(ctx); e == nil {
		if e = ops.Health(ctx); e == nil {
			return advance(root, r, "healthy")
		} else if errors.Is(e, ErrUnsafeRollback) {
			if er := advance(root, r, "review_required"); er != nil {
				return er
			}
			return e
		}
	}
	// A timed-out startup must not consume the rollback timeout.
	recovery, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	return RollbackCutover(recovery, root, live, stage, r, ops)
}

// Rollback is also the only restart recovery operation after a possible swap.
// It accepts only the original tree verified against the retained backup. The
// candidate may have legitimately changed during boot; never overwrite it.
func RollbackCutover(ctx context.Context, root, live, stage string, r *Cutover, ops CutoverOps) error {
	if r.Phase == "reserved" {
		return advance(root, r, "aborted")
	}
	if ops.Stop == nil || ops.Exchange == nil {
		return errors.New("missing recovery operations")
	}
	if e := ops.Stop(ctx); e != nil {
		return e
	}
	if e := backupFor(ctx, root, *r); e != nil {
		return e
	}
	if e := verifyRootPair(live, stage); e != nil {
		return e
	}
	l, e := Inventory(ctx, live)
	if e != nil {
		return e
	}
	s, e := Inventory(ctx, stage)
	if e != nil {
		return e
	}
	switch r.Phase {
	case "reserved":
		if l != r.Before || s != r.After {
			return errors.New("unresolved reservation inventories")
		}
		return advance(root, r, "aborted")
	case "swap_pending":
		if l == r.Before && s == r.After {
			return advance(root, r, "aborted")
		}
		if l != r.After || s != r.Before {
			return errors.New("uncertain swap; preserve both trees")
		}
	case "candidate_active", "booting", "review_required", "healthy":
		if r.Phase == "healthy" && r.Runtime == nil {
			return errors.New("healthy same-runtime cutover is not automatically recoverable")
		}
		if s != r.Before {
			return errors.New("original rollback inventory changed")
		}
	case "rollback_pending":
		if l == r.Before {
			return advance(root, r, "rolled_back")
		}
		if s != r.Before {
			return errors.New("uncertain rollback; preserve both trees")
		}
	default:
		return errors.New("cutover is not recoverable by automatic rollback")
	}
	if r.Phase != "rollback_pending" {
		if e = advance(root, r, "rollback_pending"); e != nil {
			return e
		}
	}
	if e = ops.Exchange(live, stage); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(live)); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(stage)); e != nil {
		return e
	}
	if l, e = Inventory(ctx, live); e != nil || l != r.Before {
		return errors.New("restored inventory mismatch")
	}
	return advance(root, r, "rolled_back")
}

// LiveObservation distinguishes a terminal phase written into an active marker
// from a final receipt whose durable maintenance marker has been retired.
type LiveObservation struct {
	Cutover
	Fenced bool `json:"fenced"`
}

func ObserveLive(root, server, attempt string) (LiveObservation, error) {
	if !attemptPattern.MatchString(attempt) {
		return LiveObservation{}, errors.New("invalid attempt")
	}
	a, e := LiveActive(root, server)
	if e == nil && a.Attempt == attempt {
		return LiveObservation{a, true}, nil
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return LiveObservation{}, e
	}
	dir, e := liveDir(root, server, false)
	if e != nil {
		return LiveObservation{}, e
	}
	r, e := readCutover(filepath.Join(dir, attempt+".json"))
	if e != nil {
		return LiveObservation{}, e
	}
	if r.Server != server || r.Attempt != attempt || (r.Phase != "healthy" && r.Phase != "rolled_back" && r.Phase != "aborted") {
		return LiveObservation{}, errors.New("invalid final receipt")
	}
	return LiveObservation{r, false}, nil
}
