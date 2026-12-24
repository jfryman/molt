// Package runstate keeps rotation runs in the secret store, under a path molt
// owns, so a run survives a restart and only one process drives it.
//
//	<base>/runs/<credential>    the run, its events, totals (no values)
//	<base>/locks/<credential>   who drives it right now, and until when
//	<base>/staged/<credential>  the new value, until every copy has it
package runstate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/plugin"
)

// Docs stores documents with check-and-set. Version 0 means "never written".
type Docs interface {
	GetDoc(ctx context.Context, path string, out any) (int, error)
	PutDoc(ctx context.Context, path string, doc any, cas int) (int, error)
	// DestroyDoc removes the contents for good, up to and including version.
	DestroyDoc(ctx context.Context, path string, version int) error
}

// DefaultTTL is how long a lock outlives a process that was killed.
const DefaultTTL = time.Minute

// ErrBusy means another process drives this credential's run.
var ErrBusy = errors.New("another molt is working on this credential")

// ErrLost means this process no longer holds the run: stop, someone else has it.
var ErrLost = errors.New("another molt took over this run")

// Store opens sessions on runs.
type Store struct {
	Docs Docs
	Base string
	TTL  time.Duration // default DefaultTTL
	Now  func() time.Time
}

// Record is the stored document of one credential.
type Record struct {
	Run         *rotation.Run          `json:"run,omitempty"`
	Totals      map[rotation.State]int `json:"totals,omitempty"` // finished runs by outcome
	LastSuccess time.Time              `json:"last_success,omitzero"`
	Seq         string                 `json:"seq,omitempty"` // random per save
}

type lockDoc struct {
	Owner string    `json:"owner"`
	Who   string    `json:"who"`
	Until time.Time `json:"until"`
}

type stagedDoc struct {
	RunID      string `json:"run_id"`
	Value      string `json:"value"`
	ProviderID string `json:"provider_id,omitempty"`
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	// Without Go's monotonic reading, which stands still while the machine
	// sleeps: another molt may have taken over in that time.
	return time.Now().Round(0)
}

func (s *Store) ttl() time.Duration {
	if s.TTL > 0 {
		return s.TTL
	}
	return DefaultTTL
}

func (s *Store) runPath(id string) string    { return s.Base + "/runs/" + id }
func (s *Store) lockPath(id string) string   { return s.Base + "/locks/" + id }
func (s *Store) stagedPath(id string) string { return s.Base + "/staged/" + id }

// Peek reads a credential's record without a lock. No record is not an error.
func (s *Store) Peek(ctx context.Context, id string) (Record, error) {
	var rec Record
	_, err := s.Docs.GetDoc(ctx, s.runPath(id), &rec)
	if errors.Is(err, plugin.ErrNotFound) {
		return Record{}, nil
	}
	return rec, err
}

// Session is the right to drive one credential's run. It implements
// rotation.Persister. Use Context for the work: it ends when the lock is lost.
type Session struct {
	s       *Store
	id      string
	rec     Record
	version int

	mu     sync.Mutex // guards lock and lockV
	lock   lockDoc
	lockV  int
	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{}
}

var _ rotation.Persister = (*Session)(nil)

// unsure: the write may have happened. A conflict counts too, because a
// request that something on the way delivers twice conflicts with itself.
func unsure(err error) bool {
	return errors.Is(err, plugin.ErrUnavailable) || errors.Is(err, plugin.ErrCASConflict)
}

func random() (string, error) {
	b := make([]byte, 12)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}

// Open takes the lock for a credential and loads its record. It returns
// ErrBusy when another live process has it.
func (s *Store) Open(ctx context.Context, id string) (*Session, error) {
	owner, err := random()
	if err != nil {
		return nil, err
	}
	var held lockDoc
	v, err := s.Docs.GetDoc(ctx, s.lockPath(id), &held)
	if err != nil && !errors.Is(err, plugin.ErrNotFound) {
		return nil, fmt.Errorf("reading the lock: %w", err)
	}
	if err == nil && held.Until.After(s.now()) {
		return nil, fmt.Errorf("%w (%s, lock ends %s)", ErrBusy, held.Who, held.Until.UTC().Format(time.RFC3339))
	}
	host, _ := os.Hostname()
	x := &Session{s: s, id: id, done: make(chan struct{})}
	x.lock = lockDoc{Owner: owner, Who: fmt.Sprintf("%s pid %d", host, os.Getpid()), Until: s.now().Add(s.ttl())}
	x.lockV, err = s.Docs.PutDoc(ctx, s.lockPath(id), x.lock, v)
	if unsure(err) {
		// Our own write, with its answer lost or doubled?
		var cur lockDoc
		if cv, gerr := s.Docs.GetDoc(ctx, s.lockPath(id), &cur); gerr == nil && cur.Owner == owner {
			x.lockV, err = cv, nil
		}
	}
	if errors.Is(err, plugin.ErrCASConflict) {
		return nil, fmt.Errorf("%w (it took the lock at the same moment)", ErrBusy)
	}
	if err != nil {
		return nil, fmt.Errorf("taking the lock: %w", err)
	}
	x.ctx, x.cancel = context.WithCancelCause(ctx)
	go x.renew()
	x.version, err = s.Docs.GetDoc(x.ctx, s.runPath(id), &x.rec)
	if err != nil && !errors.Is(err, plugin.ErrNotFound) {
		x.Close()
		return nil, fmt.Errorf("reading the run: %w", err)
	}
	return x, nil
}

// Context is cancelled when the lock is lost or the session is closed.
func (x *Session) Context() context.Context { return x.ctx }

// Record is what is stored now.
func (x *Session) Record() Record { return x.rec }

// Run is the stored run, or nil.
func (x *Session) Run() *rotation.Run { return x.rec.Run }

func (x *Session) renew() {
	defer close(x.done)
	tick := time.NewTicker(x.s.ttl() / 4)
	defer tick.Stop()
	for {
		select {
		case <-x.ctx.Done():
			return
		case <-tick.C:
		}
		x.mu.Lock()
		x.renewOnce()
		x.mu.Unlock()
	}
}

// Held implements rotation.Persister. A process that was stopped for a while
// finds out here, before it does anything, and not at the next renewal.
func (x *Session) Held() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() == nil && !x.fresh() {
		x.renewOnce()
	}
	return context.Cause(x.ctx)
}

// fresh: the lock lasts long enough to start something.
func (x *Session) fresh() bool { return x.s.now().Add(x.s.ttl() / 4).Before(x.lock.Until) }

// renewOnce extends the lock, or ends the session when it cannot. Call it
// with mu held.
func (x *Session) renewOnce() {
	ttl := x.s.ttl()
	next := x.lock
	next.Until = x.s.now().Add(ttl)
	// Never let a slow answer outlive the lock.
	rctx, stop := context.WithTimeout(x.ctx, ttl/4)
	v, err := x.s.Docs.PutDoc(rctx, x.s.lockPath(x.id), next, x.lockV)
	stop()
	switch {
	case err == nil:
		x.lock, x.lockV = next, v
	case unsure(err):
		// Ours after an answer that got lost, or someone else's?
		var cur lockDoc
		rctx, stop := context.WithTimeout(x.ctx, ttl/4)
		v, gerr := x.s.Docs.GetDoc(rctx, x.s.lockPath(x.id), &cur)
		stop()
		if gerr == nil && cur.Owner == x.lock.Owner {
			x.lock, x.lockV = cur, v
		} else if gerr == nil {
			x.cancel(ErrLost)
		}
	}
	if x.ctx.Err() == nil && !x.fresh() {
		x.cancel(fmt.Errorf("%w: the lock could not be renewed", ErrLost))
	}
}

// Close gives the lock back. The run stays stored.
func (x *Session) Close() {
	x.cancel(context.Canceled)
	<-x.done
	x.mu.Lock()
	defer x.mu.Unlock()
	ctx, stop := context.WithTimeout(context.WithoutCancel(x.ctx), 10*time.Second)
	defer stop()
	free := x.lock
	free.Until = time.Time{}
	// If this fails, the lock ends by itself; if someone else has it, it conflicts.
	for try := 0; try < 3; try++ {
		_, err := x.s.Docs.PutDoc(ctx, x.s.lockPath(x.id), free, x.lockV)
		if !unsure(err) {
			return
		}
		// A renewal that we just cut off may have got through and moved the version.
		var cur lockDoc
		if v, gerr := x.s.Docs.GetDoc(ctx, x.s.lockPath(x.id), &cur); gerr == nil {
			if cur.Owner != x.lock.Owner || cur.Until.IsZero() {
				return
			}
			x.lockV = v
			continue
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Prepare makes room for a new run: the last one must have ended, and its
// staged value, if any, is removed. After "broken" that value may be the only
// working one, so discard has to say it is no longer needed.
func (x *Session) Prepare(ctx context.Context, discard bool) error {
	if r := x.rec.Run; r != nil && !r.State.Terminal() {
		return fmt.Errorf("a run of this credential is still open (state %s, started %s)", r.State, r.StartedAt.UTC().Format(time.RFC3339))
	}
	var d stagedDoc
	v, err := x.s.Docs.GetDoc(ctx, x.s.stagedPath(x.id), &d)
	if errors.Is(err, plugin.ErrNotFound) {
		return x.s.Docs.DestroyDoc(ctx, x.s.stagedPath(x.id), v) // it may only be marked as deleted
	}
	if err != nil {
		return fmt.Errorf("checking for a staged value: %w", err)
	}
	if (x.rec.Run == nil || x.rec.Run.State == rotation.Broken) && !discard {
		return fmt.Errorf("the last run did not end well and its new value is still kept in %s; it may be the only one that works. When you no longer need it, start again with --discard-staged", x.s.stagedPath(x.id))
	}
	return x.s.Docs.DestroyDoc(ctx, x.s.stagedPath(x.id), v)
}

// Save implements rotation.Persister.
func (x *Session) Save(ctx context.Context, r *rotation.Run) error {
	seq, err := random()
	if err != nil {
		return err
	}
	next := Record{Run: r, Totals: map[rotation.State]int{}, LastSuccess: x.rec.LastSuccess, Seq: seq}
	for k, n := range x.rec.Totals {
		next.Totals[k] = n
	}
	if r.State.Terminal() {
		next.Totals[r.State]++
		if r.State == rotation.Done {
			next.LastSuccess = r.EndedAt
		}
	}
	v, err := x.s.Docs.PutDoc(ctx, x.s.runPath(x.id), next, x.version)
	if unsure(err) {
		// The answer got lost or doubled; the write may still have happened.
		var cur Record
		if cv, gerr := x.s.Docs.GetDoc(ctx, x.s.runPath(x.id), &cur); gerr == nil && cur.Seq == seq {
			v, err = cv, nil
		}
	}
	if errors.Is(err, plugin.ErrCASConflict) {
		return ErrLost
	}
	if err != nil {
		return err
	}
	x.version, x.rec = v, next
	return nil
}

// Stage implements rotation.Persister.
func (x *Session) Stage(ctx context.Context, runID string, value []byte, providerID string) error {
	want := stagedDoc{RunID: runID, Value: string(value), ProviderID: providerID}
	// This may be the first thing a process does after a long sleep, and here
	// the version check would not stop it: it reads the version itself.
	if err := x.Held(); err != nil {
		return err
	}
	var cur stagedDoc
	v, err := x.s.Docs.GetDoc(ctx, x.s.stagedPath(x.id), &cur)
	switch {
	case err == nil && cur.RunID != runID:
		return errors.New("another run's value is still staged")
	case err == nil && cur == want:
		return nil
	case err != nil && !errors.Is(err, plugin.ErrNotFound):
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// From here on an end of ctx cuts nothing off: a write whose answer nobody
	// waited for may have left the value there with nobody to know.
	cctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	_, perr := x.s.Docs.PutDoc(cctx, x.s.stagedPath(x.id), want, v)
	if perr != nil && !unsure(perr) {
		return perr
	}
	// Only the holder of the lock writes here, so a conflict that is not our
	// own write means that we no longer hold it.
	if errors.Is(perr, plugin.ErrCASConflict) {
		perr = ErrLost
	}
	// Trust it only once it reads back.
	cur = stagedDoc{}
	at, err := x.s.Docs.GetDoc(cctx, x.s.stagedPath(x.id), &cur)
	if err != nil && perr == nil {
		return err
	}
	if cur != want && errors.Is(perr, ErrLost) {
		return ErrLost
	}
	if cur != want {
		return errors.Join(errors.New("the staged value did not read back"), perr)
	}
	err = x.Held()
	if errors.Is(err, ErrLost) {
		// It fell asleep in between, and someone else went on.
		return errors.Join(err, x.takeBack(cctx, runID, at))
	}
	return err // interrupted by a person: the value stays, "molt resume" uses it
}

// takeBack removes a value that this process staged too late, up to version at.
// While the run it belongs to may still need it, it stays: the new holder may
// have found it already, and removes it when the run no longer needs it.
func (x *Session) takeBack(ctx context.Context, runID string, at int) error {
	rec, err := x.s.Peek(ctx, x.id)
	if err != nil {
		return fmt.Errorf("a value may be left in %s: %w", x.s.stagedPath(x.id), err)
	}
	if rec.Run != nil && rec.Run.ID == runID && !rec.Run.State.StagedDone() {
		return nil
	}
	return x.s.Docs.DestroyDoc(ctx, x.s.stagedPath(x.id), at)
}

// Staged implements rotation.Persister.
func (x *Session) Staged(ctx context.Context, runID string) (value []byte, providerID string, err error) {
	_, d, err := x.staged(ctx, runID)
	return []byte(d.Value), d.ProviderID, err
}

func (x *Session) staged(ctx context.Context, runID string) (int, stagedDoc, error) {
	var d stagedDoc
	v, err := x.s.Docs.GetDoc(ctx, x.s.stagedPath(x.id), &d)
	if err != nil {
		return 0, stagedDoc{}, err
	}
	if d.RunID != runID {
		return 0, stagedDoc{}, plugin.ErrNotFound
	}
	return v, d, nil
}

// Unstage implements rotation.Persister. The value goes with all its versions,
// but never a version that another run staged after we looked.
func (x *Session) Unstage(ctx context.Context, runID string) error {
	v, _, err := x.staged(ctx, runID)
	if errors.Is(err, plugin.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return x.s.Docs.DestroyDoc(ctx, x.s.stagedPath(x.id), v)
}
