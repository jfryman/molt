package runstate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/baotest"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/plugin"
	"github.com/jfryman/molt/plugin/store/openbao"
)

func docs(t *testing.T) *openbao.Store {
	srv := baotest.Start(t)
	t.Setenv("T", srv.Token)
	kv, err := openbao.New(map[string]string{"address": srv.Addr, "mount": "secret", "auth": "token", "token_env": "T"})
	if err != nil {
		t.Fatal(err)
	}
	return kv
}

func TestOnlyOneGetsTheLock(t *testing.T) {
	s := &Store{Docs: docs(t), Base: "molt"}
	ctx := context.Background()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var got []*Session
	busy := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x, err := s.Open(ctx, "c")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				got = append(got, x)
			case errors.Is(err, ErrBusy):
				busy++
			default:
				t.Errorf("open: %v", err)
			}
		}()
	}
	wg.Wait()
	if len(got) != 1 || busy != 7 {
		t.Fatalf("%d got the lock, %d were refused", len(got), busy)
	}
	if x, err := s.Open(ctx, "other"); err != nil {
		t.Fatalf("another credential: %v", err)
	} else {
		x.Close()
	}
	got[0].Close()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	x.Close()
}

func TestLockIsRenewedAndLossStopsTheWork(t *testing.T) {
	kv := docs(t)
	s := &Store{Docs: kv, Base: "molt", TTL: 400 * time.Millisecond}
	ctx := context.Background()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if _, err := s.Open(ctx, "c"); !errors.Is(err, ErrBusy) {
		t.Fatalf("lock not renewed: %v", err)
	}
	if x.Context().Err() != nil {
		t.Fatal("holder stopped")
	}
	r := &rotation.Run{ID: "1", CredentialID: "c", State: rotation.Watch}
	if err := x.Save(ctx, r); err != nil {
		t.Fatal(err)
	}

	// Someone takes over, as after a long pause of the first process.
	var d lockDoc
	v, err := kv.GetDoc(ctx, "molt/locks/c", &d)
	for err == nil {
		if _, err = kv.PutDoc(ctx, "molt/locks/c", lockDoc{Owner: "thief", Until: time.Now().Add(time.Hour)}, v); err == nil {
			break
		}
		v, err = kv.GetDoc(ctx, "molt/locks/c", &d)
	}
	select {
	case <-x.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("work went on without the lock")
	}
	if !errors.Is(context.Cause(x.Context()), ErrLost) {
		t.Fatalf("cause: %v", context.Cause(x.Context()))
	}
	x.Close()
	if _, err := kv.GetDoc(ctx, "molt/locks/c", &d); err != nil || d.Owner != "thief" || d.Until.IsZero() {
		t.Fatal("Close gave away someone else's lock")
	}
}

func TestSaveNoticesAnotherWriter(t *testing.T) {
	kv := docs(t)
	s := &Store{Docs: kv, Base: "molt"}
	ctx := context.Background()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	r := &rotation.Run{ID: "1", CredentialID: "c", State: rotation.Plan}
	if err := x.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := kv.PutDoc(ctx, "molt/runs/c", Record{Run: r}, x.version); err != nil {
		t.Fatal(err)
	}
	if err := x.Save(ctx, r); !errors.Is(err, ErrLost) {
		t.Fatalf("want ErrLost, got %v", err)
	}
}

// lostAnswer writes a run, then says it does not know.
type lostAnswer struct{ Docs }

func (l lostAnswer) PutDoc(ctx context.Context, p string, d any, cas int) (int, error) {
	v, err := l.Docs.PutDoc(ctx, p, d, cas)
	if err != nil || !strings.Contains(p, "/runs/") {
		return v, err
	}
	return 0, plugin.ErrUnavailable
}

func TestSaveSurvivesALostAnswer(t *testing.T) {
	s := &Store{Docs: lostAnswer{docs(t)}, Base: "molt"}
	ctx := context.Background()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	r := &rotation.Run{ID: "1", CredentialID: "c", State: rotation.Plan}
	for i := 1; i <= 2; i++ {
		if err := x.Save(ctx, r); err != nil || x.version != i {
			t.Fatalf("save %d: version %d, %v", i, x.version, err)
		}
	}
}

func TestStagedValueIsNotDroppedAfterBroken(t *testing.T) {
	s := &Store{Docs: docs(t), Base: "molt"}
	ctx := context.Background()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	r := &rotation.Run{ID: "1", CredentialID: "c", State: rotation.Watch}
	if err := errors.Join(x.Save(ctx, r), x.Stage(ctx, "1", []byte(newVal), "id-1")); err != nil {
		t.Fatal(err)
	}
	if err := x.Prepare(ctx, true); err == nil || !strings.Contains(err.Error(), "still open") {
		t.Fatalf("started over an open run: %v", err)
	}
	r.State = rotation.Broken
	if err := x.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := x.Prepare(ctx, false); err == nil || !strings.Contains(err.Error(), "--discard-staged") {
		t.Fatalf("dropped the staged value: %v", err)
	}
	if err := x.Stage(ctx, "2", []byte(oldVal), ""); err == nil {
		t.Fatal("another run overwrote the staged value")
	}
	if v, id, err := x.Staged(ctx, "1"); err != nil || string(v) != newVal || id != "id-1" {
		t.Fatalf("staged value: %v", err)
	}
	if err := x.Prepare(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Staged(ctx, "1"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("after discard: %v", err)
	}
	if x.rec.Totals[rotation.Broken] != 1 {
		t.Fatalf("totals %v", x.rec.Totals)
	}
}

// While a machine sleeps, Go's monotonic clock stands still and the renewal
// timer does not run. The first question after it wakes up must be about the
// time on the wall.
func TestLockAfterTheMachineSlept(t *testing.T) {
	kv := docs(t)
	if strings.Contains((&Store{}).now().String(), "m=") {
		t.Fatal("the clock has a monotonic reading")
	}
	var mu sync.Mutex
	slept := time.Duration(0)
	s := &Store{Docs: kv, Base: "molt", Now: func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return time.Now().Round(0).Add(slept)
	}}
	ctx := context.Background()
	sleep := func(d time.Duration) { mu.Lock(); slept += d; mu.Unlock() }

	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	sleep(5 * time.Minute)
	if err := x.Held(); err != nil || !x.fresh() {
		t.Fatalf("nobody took over, so it may go on with a new lock: %v", err)
	}
	sleep(5 * time.Minute)
	y, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	defer y.Close()
	if err := x.Held(); !errors.Is(err, ErrLost) || x.Context().Err() == nil {
		t.Fatalf("another one took over: %v", err)
	}
	if err := y.Held(); err != nil {
		t.Fatal(err)
	}
}

// doubled delivers every write twice and passes on the second answer.
type doubled struct{ Docs }

func (d doubled) PutDoc(ctx context.Context, p string, doc any, cas int) (int, error) {
	_, _ = d.Docs.PutDoc(ctx, p, doc, cas)
	return d.Docs.PutDoc(ctx, p, doc, cas)
}

func TestOwnWriteDeliveredTwiceIsNotSomeoneElse(t *testing.T) {
	s := &Store{Docs: doubled{docs(t)}, Base: "molt", TTL: 200 * time.Millisecond}
	ctx := context.Background()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	r := &rotation.Run{ID: "1", CredentialID: "c", State: rotation.Plan}
	if err := errors.Join(x.Save(ctx, r), x.Stage(ctx, "1", []byte(newVal), ""), x.Save(ctx, r)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // renewals
	if err := x.Held(); err != nil {
		t.Fatal(err)
	}
}

// Close cuts off a renewal that reached the server: the lock must still go.
func TestCloseDuringARenewalGivesTheLockBack(t *testing.T) {
	kv := docs(t)
	s := &Store{Docs: kv, Base: "molt"}
	ctx := context.Background()
	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	next := x.lock
	next.Until = time.Now().Add(DefaultTTL)
	if _, err := kv.PutDoc(ctx, "molt/locks/c", next, x.lockV); err != nil { // the renewal nobody heard back from
		t.Fatal(err)
	}
	x.Close()
	y, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatalf("still locked: %v", err)
	}
	y.Close()
}

// A process that slept while it staged a value takes it away again.
func TestStageAfterTheLockWasLost(t *testing.T) {
	kv := docs(t)
	var mu sync.Mutex
	slept := time.Duration(0)
	s := &Store{Docs: kv, Base: "molt", Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Round(0).Add(slept) }}
	ctx := context.Background()
	takeOver := func() {
		mu.Lock()
		slept += 5 * time.Minute
		mu.Unlock()
		y, err := s.Open(ctx, "c")
		if err != nil {
			t.Error(err)
			return
		}
		y.Close()
	}
	gone := func() {
		t.Helper()
		var d stagedDoc
		if _, err := kv.GetDoc(ctx, "molt/staged/c", &d); !errors.Is(err, plugin.ErrNotFound) {
			t.Fatalf("a value is left: %v", err)
		}
	}

	x, err := s.Open(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	takeOver()
	if err := x.Stage(ctx, "1", []byte(newVal), ""); !errors.Is(err, ErrLost) {
		t.Fatalf("slept before: %v", err)
	}
	gone()
	x.Close()

	if x, err = (&Store{Docs: afterPut{kv, takeOver}, Base: s.Base, Now: s.Now}).Open(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := x.Stage(ctx, "1", []byte(newVal), ""); !errors.Is(err, ErrLost) {
		t.Fatalf("slept in the middle: %v", err)
	}
	gone()
}

type afterPut struct {
	Docs
	do func()
}

func (a afterPut) PutDoc(ctx context.Context, p string, d any, cas int) (int, error) {
	v, err := a.Docs.PutDoc(ctx, p, d, cas)
	if strings.Contains(p, "/staged/") {
		a.do()
	}
	return v, err
}

// duringPut runs do while the staged value is on its way to the store, then
// waits until the session has noticed.
type duringPut struct {
	Docs
	do   func()
	sess func() *Session
}

func (d duringPut) PutDoc(ctx context.Context, p string, doc any, cas int) (int, error) {
	if !strings.Contains(p, "/staged/") {
		return d.Docs.PutDoc(ctx, p, doc, cas)
	}
	// The store gets the write, whatever happens to the one who asked.
	v, err := d.Docs.PutDoc(context.WithoutCancel(ctx), p, doc, cas)
	d.do()
	<-d.sess().Context().Done()
	if ctx.Err() != nil {
		return 0, errors.Join(plugin.ErrUnavailable, ctx.Err())
	}
	return v, err
}

// The session ends while the value is being staged. What stays in the store
// depends on who may still need it.
func TestStageCutOff(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state rotation.State // of the stored run, as the new holder left it
		runID string
		lost  bool // the lock went to someone else; otherwise a person pressed Ctrl-C
		stays bool
	}{
		{"the run is past it", rotation.Watch, "1", true, false},
		{"the run is over", rotation.Done, "1", true, false},
		{"another run", rotation.Mint, "2", true, false},
		{"the new holder may use it", rotation.Write, "1", true, true},
		{"broken: it may be the only one that works", rotation.Broken, "1", true, true},
		{"interrupted", rotation.Mint, "1", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kv := docs(t)
			ctx, interrupt := context.WithCancel(context.Background())
			defer interrupt()
			s := &Store{Docs: kv, Base: "molt"}
			var x *Session
			do := interrupt
			if tc.lost {
				do = func() {
					y := &Session{s: s, id: "c", version: x.version}
					if err := y.Save(context.Background(), &rotation.Run{ID: tc.runID, State: tc.state}); err != nil {
						t.Error(err)
					}
					x.cancel(ErrLost)
				}
			}
			var err error
			x, err = (&Store{Docs: duringPut{kv, do, func() *Session { return x }}, Base: s.Base}).Open(ctx, "c")
			if err != nil {
				t.Fatal(err)
			}
			defer x.Close()
			err = x.Stage(x.Context(), "1", []byte(newVal), "")
			if err == nil || errors.Is(err, ErrLost) != tc.lost {
				t.Fatalf("Stage: %v", err)
			}
			var d stagedDoc
			_, err = kv.GetDoc(context.Background(), "molt/staged/c", &d)
			if stays := err == nil && d.Value == newVal; stays != tc.stays {
				t.Fatalf("the value stays: %v, want %v (%v)", stays, tc.stays, err)
			}
		})
	}
}
