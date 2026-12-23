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
	if err := errors.Join(x.Save(ctx, r), x.Stage(ctx, "1", []byte(newVal))); err != nil {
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
	if err := x.Stage(ctx, "2", []byte(oldVal)); err == nil {
		t.Fatal("another run overwrote the staged value")
	}
	if v, err := x.Staged(ctx, "1"); err != nil || string(v) != newVal {
		t.Fatalf("staged value: %v", err)
	}
	if err := x.Prepare(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Staged(ctx, "1"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("after discard: %v", err)
	}
	if x.rec.Totals[rotation.Broken] != 1 {
		t.Fatalf("totals %v", x.rec.Totals)
	}
}
