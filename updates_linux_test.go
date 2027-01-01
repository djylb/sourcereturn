//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/sourcereturn/netown"

	"golang.org/x/sys/unix"
)

func testTargetUpdates(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	setupLAN(ctx, t, run)
	enableWAN(run)
	cfg := lanConfig(t.TempDir())
	reserveSecondLAN(run, &cfg)
	cfg.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("198.18.1.1:6000")}
	d := openTest(ctx, t, cfg)
	testLeaseReuse(ctx, t, d, run)
	old := cfg.Forwarded[1].UDP[0]
	next := Targets{Forwarded: cfg.Forwarded[:1]}
	testFailedGrowth(ctx, t, d, next, old)
	if err := d.SetTargets(ctx, cfg.targets()); err != nil {
		t.Fatal("reactivate the still available endpoint", err)
	}
	if err := d.SetTargets(ctx, next); err != nil {
		t.Fatal(err)
	}
	var err error
	run("ip", "link", "del", "lan1")
	if _, err = d.observe(ctx, true); err != nil {
		t.Fatal("revoked address", err)
	}
	if err = d.SetTargets(ctx, cfg.targets()); !errors.Is(err, ErrNotLocal) {
		t.Fatal("reactivated removed address", err)
	}
	move := Targets{Forwarded: cloneLAN(next.Forwarded)}
	move.Forwarded[0].UDP = append(move.Forwarded[0].UDP, old)
	if err = d.SetTargets(ctx, move); !errors.Is(err, ErrTargetConflict) || !strings.Contains(err.Error(), "lan1") {
		t.Fatal("missing move diagnostic", err)
	}
	next.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:6001")}
	if err = d.SetTargets(ctx, next); err != nil {
		t.Fatal("growth after interface removal", err)
	}
	if err = d.SetUDP(ctx, next.DedicatedTCP); err != nil {
		t.Fatal("UDP change after interface removal", err)
	}
	if _, err = d.observe(ctx, true); err != nil {
		t.Fatal(err)
	}
}

func testFailedGrowth(ctx context.Context, t *testing.T, d *Dialer, next Targets, old netip.AddrPort) {
	t.Helper()
	visitor := netip.MustParseAddrPort("192.0.2.2:44001")
	flow, err := d.DialUDP(ctx, visitor, old)
	if err != nil {
		t.Fatal(err)
	}
	bad := next
	bad.Forwarded = append(cloneLAN(next.Forwarded), Forwarded{Interface: "absent", UDP: []netip.AddrPort{netip.MustParseAddrPort("198.18.2.2:9000")}})
	if err = d.SetTargets(ctx, bad); !errors.Is(err, ErrNoRoute) {
		t.Fatal("expected failed growth", err)
	}
	if _, err = flow.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal("socket survived withdrawal", err)
	}
	for _, ap := range []netip.AddrPort{old, bad.Forwarded[1].UDP[0]} {
		if _, err = d.DialUDP(ctx, visitor, ap); !errors.Is(err, ErrDenied) {
			t.Fatal("unexpected admission", ap, err)
		}
	}
}

// Re-register the same key before retiring its old owner. Exercise both
// delayed batch application and a late individual close.
func testLeaseReuse(ctx context.Context, t *testing.T, d *Dialer, run func(string, ...string) string) {
	t.Helper()
	h := linuxHost(t, d)
	target := d.cfg.Forwarded[0].UDP[0]
	visitor := netip.MustParseAddrPort("192.0.2.2:44000")
	f, err := d.DialUDP(ctx, visitor, target)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, f, nil)
	var batch flowBatch
	first, err := h.remember(ctx, visitor, udpProtocol, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = first(&batch); err != nil {
		t.Fatal(err)
	}
	second, err := h.remember(ctx, visitor, udpProtocol, target)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := h.remember(ctx, visitor, udpProtocol, target)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(second(nil), h.members.retireBatch(ctx, batch.keys)); err != nil {
		t.Fatal(err)
	}
	if out := run("nft", "list", "ruleset"); !strings.Contains(out, " . 44000 timeout 10m expires ") {
		t.Fatal("stale close shortened the current lease", out)
	}
	if err = latest(nil); err != nil {
		t.Fatal(err)
	}
}

func TestRevocationBeforeWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := lanConfig("")
	h := &linuxSourceHost{state: sourceJournal{Config: cfg}, repairs: repairBudget()}
	d := &Dialer{host: h, cfg: cfg, done: make(chan struct{})}
	d.updates = make(chan struct{}, 1)
	a, child, err := d.startAttempt(ctx, tcpProtocol, cfg.Forwarded[0].TCP[:1], false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.endAttempt(a)
	d.updates <- struct{}{}
	h.mu.Lock()
	result := make(chan error, 1)
	go func() { result <- d.SetTargets(ctx, Targets{}) }()
	<-child.Done()
	h.mu.Unlock()
	<-d.updates
	if err = <-result; err != nil || ctx.Err() != nil || !errors.Is(child.Err(), context.Canceled) {
		t.Fatal("revocation waited for the writer", err, child.Err())
	}
}

func TestRevocationDuringClose(t *testing.T) {
	d := new(Dialer)
	started, release := make(chan struct{}), make(chan struct{})
	first, peer := net.Pipe()
	defer checkClose(t, peer, nil)
	c := &sourceConn{Conn: first, owner: d, retire: func(*flowBatch) error {
		close(started)
		<-release
		return nil
	}}
	second, other := net.Pipe()
	defer checkClose(t, other, nil)
	if err := other.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { _ = c.Close() }()
	<-started
	done := make(chan error, 1)
	go func() {
		done <- d.closeRemoved(t.Context(), []*sourceConn{c, {Conn: second, owner: d}})
	}()
	// EOF proves the second socket closed before the first retirement
	// was allowed to finish. The deadline only bounds a failed test.
	_, err := other.Read(make([]byte, 1))
	close(release)
	if !errors.Is(err, io.EOF) {
		t.Error("another retirement blocked revocation", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

type disappearingObject struct {
	returnFixture
	busy bool
}

func (f *disappearingObject) add(ctx context.Context, i int, partial string, wrote *bool) error {
	if f.busy {
		return unix.EBUSY
	}
	return f.returnFixture.add(ctx, i, partial, wrote)
}

func (*disappearingObject) inspect(context.Context) (sourceInspection, error) {
	return sourceInspection{}, nil
}

func TestRepairCountsWrites(t *testing.T) {
	f := &disappearingObject{busy: true}
	h := linuxSourceHost{repairs: repairBudget(), driver: f, state: sourceJournal{Config: fixtureConfig()}, save: func(sourceJournal) error { return nil }}
	h.state.record(returnRoute, fixtureOwned)
	now := time.Unix(5000, 0)
	for _, cause := range []error{unix.EBUSY, netown.ErrMissing} {
		for range repairLimit {
			if fixed, err := h.repair(t.Context(), sourceInspection{}, true, now); fixed || !errors.Is(err, cause) {
				t.Fatal(fixed, err, cause)
			}
			now = now.Add(time.Second)
		}
		f.busy = false
	}
	if _, err := h.repair(t.Context(), sourceInspection{}, true, now); !errors.Is(err, ErrReloadLimit) || len(f.log) != repairLimit {
		t.Fatal(err, f.log)
	}
}

type timeoutHost struct{ socketHost }

func (*timeoutHost) inspectLive(context.Context, bool, time.Time, Targets) (bool, error) {
	return false, context.DeadlineExceeded
}

func TestRenewDuringPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		d := &Dialer{host: new(timeoutHost), cfg: Config{CheckInterval: time.Second}}
		notices := make(chan struct{}, 1)
		calls := 0
		go func() { _ = d.watch(ctx, notices) }()
		go func() {
			_ = d.renewLeases(ctx, notices, func(context.Context, time.Time) error {
				calls++
				if calls == 1 {
					return unix.ENOBUFS
				}
				return nil
			})
		}()
		synctest.Wait()
		time.Sleep(refreshInterval)
		synctest.Wait()
		if err := d.PauseErr(); !errors.Is(err, ErrTemporary) || !errors.Is(err, unix.ENOBUFS) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		time.Sleep(liveLease)
		synctest.Wait()
		if calls < int(liveLease/refreshInterval) || d.Err() != nil || errors.Is(d.PauseErr(), unix.ENOBUFS) {
			t.Fatal(calls, d.Err(), d.PauseErr())
		}
		if _, _, err := d.startAttempt(ctx, tcpProtocol, nil, false); !errors.Is(err, ErrTemporary) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		d.setPause(&d.paused, nil)
		if d.PauseErr() != nil {
			t.Fatal(d.PauseErr())
		}
	})
}

func TestTemporaryFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "sh", "-c", "kill -TERM $$").Run()
	if err == nil || !netown.Temporary(netown.Diagnostic("tool", err)) {
		t.Fatal(err)
	}
	for _, cause := range []error{unix.EMFILE, unix.ENFILE, unix.ENOMEM, unix.ENOBUFS} {
		if !netown.Temporary(netown.Diagnostic("readback", cause)) {
			t.Fatal(cause)
		}
	}
	if err = setWriteError(errSetHashFull); !errors.Is(err, ErrTemporary) || !errors.Is(err, errSetHashFull) || !strings.Contains(err.Error(), "full") {
		t.Fatal(err)
	}
}
