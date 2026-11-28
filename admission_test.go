package sourcereturn

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/lifecycle"
)

func TestInterfaceEnumerationRejectsPartialResults(t *testing.T) {
	entries := []net.Addr{&net.IPNet{IP: net.IPv4(192, 0, 2, 1), Mask: net.CIDRMask(24, 32)}}
	got, err := interfaceAddresses(entries)
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatal(got, err)
	}
	if got, err = interfaceAddresses([]net.Addr{entries[0], nil}); err == nil || got != nil {
		t.Fatal("nil interface entry returned a partial result", got, err)
	}
	entries = []net.Addr{entries[0], &net.IPAddr{IP: net.IPv6loopback}}
	if got, err = interfaceAddresses(entries); err == nil || got != nil {
		t.Fatal("partial interface list returned", got, err)
	}
}

func TestConfigBoundaries(t *testing.T) {
	c := fixtureConfig()
	c.StateDir = t.TempDir()
	c.AllowSource = func(netip.Addr) bool { return true }
	c.Table, c.Priority, c.MarkBit = 256, 32765, 1<<31
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(r *Config) { r.CheckInterval = -time.Second }, func(r *Config) { r.StateDir = filepath.Join("relative", "dir") },
		func(r *Config) { r.AllowSource = nil }, func(r *Config) { r.MarkBit = 0 },
		func(r *Config) { r.DedicatedTargets = append(r.DedicatedTargets, r.DedicatedTargets[0]) },
		func(r *Config) {
			r.DedicatedTargets = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1%lo]:80")}
		},
		func(r *Config) { r.DedicatedTargets = []netip.AddrPort{netip.MustParseAddrPort("[ff02::1]:80")} },
		func(r *Config) { r.DedicatedTargets = []netip.AddrPort{netip.MustParseAddrPort("[::]:80")} },
	} {
		r := c
		change(&r)
		if err := r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid reservation", err)
		}
	}
}

func TestAddressIsolationWithPermissivePolicy(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:80")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:80")
	h := new(socketHost)
	local := []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.2"), netip.MustParseAddr("2001:db8::2")}
	d := Dialer{host: h, done: make(chan struct{}), cfg: Config{DedicatedTargets: []netip.AddrPort{v4, v6}, AllowSource: func(netip.Addr) bool { return true }, InterfaceAddrs: func() ([]netip.Addr, error) { return local, nil }}}
	for _, pair := range []struct {
		src string
		dst netip.AddrPort
	}{
		{"::ffff:192.0.2.3", v6}, {"2001:db8::3%lo", v6}, {"2001:db8::3", v4}, {"192.0.2.3", v6},
		{"192.0.2.2", v4}, {"2001:db8::2", v6}, {"192.0.2.1", v4}, {"::1", v6}, {"fe80::1", v6}, {"ff02::1", v6},
		{"2001:db8::3", netip.MustParseAddrPort("[2001:db8::1]:81")},
	} {
		if _, err := d.DialContext(t.Context(), netip.MustParseAddr(pair.src), pair.dst); !errors.Is(err, ErrDenied) {
			t.Fatal(pair, err)
		}
	}
	if _, err := d.DialContext(t.Context(), netip.MustParseAddr("2001:db8::3"), v6); !errors.Is(err, ErrDenied) {
		t.Fatal("removed target still admitted", err)
	}
	local = []netip.Addr{v6.Addr(), {}}
	if _, err := d.DialContext(t.Context(), netip.MustParseAddr("2001:db8::3"), v6); !errors.Is(err, ErrDenied) {
		t.Fatal("invalid interface entry", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.DialContext(ctx, netip.MustParseAddr("2001:db8::3"), v6); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type monitoredHost struct {
	socketHost
	checks, closes atomic.Int32
}

func (h *monitoredHost) check(context.Context) (bool, error) {
	if h.checks.Add(1) == 1 {
		return true, nil
	}
	return false, ErrConflict
}
func (h *monitoredHost) close(context.Context) error {
	if h.closes.Add(1) == 1 {
		return fs.ErrPermission
	}
	return nil
}

func TestMonitorAndCleanupRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(monitoredHost)
		d := Dialer{host: h, done: make(chan struct{}), scope: lifecycle.New(t.Context(), lifecycle.CancelOnError()), cfg: Config{CheckInterval: time.Second}}
		if err := d.scope.Go("monitor", d.watch); err != nil {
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

func (*missedRemoval) remove(context.Context, int, string) error { return nil }

func TestCleanupRequiresDeletionReadback(t *testing.T) {
	f := new(missedRemoval)
	f.now[returnNFT] = fixtureOwned
	r := returnObjects{driver: f, state: sourceJournal{Owned: f.now}, save: func(sourceJournal) error { return nil }}
	if err := r.undo(t.Context()); !errors.Is(err, ErrConflict) || r.state.Owned != f.now {
		t.Fatal("forgot unremoved object", err, r.state)
	}
}

func TestUnopenedDialer(t *testing.T) {
	var d Dialer
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(d.Err(), net.ErrClosed) {
		t.Fatal(d.Err())
	}
	if _, err := d.DialContext(t.Context(), netip.Addr{}, netip.AddrPort{}); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if requirePlatform() != nil {
		if _, err := Open(t.Context(), Config{}); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatal(err)
		}
		if err := Recover(t.Context(), t.TempDir()); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatal(err)
		}
	}
}
