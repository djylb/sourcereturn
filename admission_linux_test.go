//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"io/fs"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/lifecycle"
)

type monitoredHost struct {
	socketHost
	checks, closes atomic.Int32
}

func (h *monitoredHost) inspectLive(context.Context, bool, time.Time, Targets) (bool, error) {
	if h.checks.Add(1) == 1 {
		return true, nil
	}
	return false, ErrConflict
}
func (h *monitoredHost) close(_ context.Context) error {
	if h.closes.Add(1) == 1 {
		return fs.ErrPermission
	}
	return nil
}

func TestMonitorAndCleanupRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(monitoredHost)
		d := Dialer{host: h, done: make(chan struct{}), scope: lifecycle.New(t.Context(), lifecycle.CancelOnError()), cfg: Config{CheckInterval: time.Second}}
		if err := d.scope.Go("monitor", func(ctx context.Context) error { return d.watch(ctx, nil) }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(time.Second) // virtual time inside synctest
		synctest.Wait()
		if h.checks.Load() != 1 || d.Err() != nil {
			t.Fatal(h.checks.Load(), d.Err())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if h.checks.Load() != 2 || h.closes.Load() != 1 || !errors.Is(d.Err(), ErrConflict) || !errors.Is(d.Err(), fs.ErrPermission) {
			t.Fatal(h.checks.Load(), h.closes.Load(), d.Err())
		}
		select {
		case <-d.Done():
		default:
			t.Fatal("Done not closed after a conflict")
		}
		if err := d.Close(); err != nil || h.closes.Load() != 2 || errors.Is(d.Err(), fs.ErrPermission) || !errors.Is(d.Err(), ErrConflict) {
			t.Fatal(h.closes.Load(), d.Err(), err)
		}
	})
}

type missedRemoval struct{ returnFixture }

func (*missedRemoval) remove(_ context.Context, _ int, _ string) error { return nil }

func TestCleanupRequiresDeletionReadback(t *testing.T) {
	f := new(missedRemoval)
	f.now[returnNFT] = fixtureOwned
	r := returnObjects{driver: f, state: sourceJournal{}, save: func(sourceJournal) error { return nil }}
	r.state.record(returnNFT, fixtureOwned)
	if err := r.undo(t.Context()); !errors.Is(err, ErrConflict) || r.state.objects() != f.now {
		t.Fatal("forgot unremoved object", err, r.state)
	}
}
