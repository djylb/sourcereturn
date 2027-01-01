package sourcereturn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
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
		func(r *Config) { r.AllowSource = nil }, func(r *Config) { r.MarkBit = 3 },
		func(r *Config) { r.DedicatedTCP = append(r.DedicatedTCP, r.DedicatedTCP[0]) },
		func(r *Config) {
			r.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1%lo]:80")}
		},
		func(r *Config) { r.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("[ff02::1]:80")} },
		func(r *Config) { r.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("[::]:80")} },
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
	d := Dialer{host: h, done: make(chan struct{}), cfg: Config{DedicatedTCP: []netip.AddrPort{v4, v6}, AllowSource: func(netip.Addr) bool { return true }, InterfaceAddrs: func() ([]netip.Addr, error) { return local, nil }}}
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

func fixtureConfig() Config {
	return Config{DedicatedTCP: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:80"), netip.MustParseAddrPort("[::1]:80")}}
}

type socketHost struct {
	started chan struct{}
	peer    net.Conn
	closed  bool
}

func (*socketHost) inspectLive(context.Context, bool, time.Time, Targets) (bool, error) {
	return false, nil
}
func (h *socketHost) close(_ context.Context) error { h.closed = true; return nil }
func (h *socketHost) dial(ctx context.Context, _ netip.Addr, _ netip.AddrPort, _ string, _ func(netip.AddrPort) error) (net.Conn, error) {
	if h.peer == nil {
		c, peer := net.Pipe()
		h.peer = peer
		return c, nil
	}
	close(h.started)
	<-ctx.Done()
	return nil, ctx.Err()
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
}

func TestValidateBeforeStateDirectorySelection(t *testing.T) {
	c := fixtureConfig()
	c.StateDir = ""
	c.Table, c.Priority, c.MarkBit = 256, 200, 4
	c.AllowSource = func(netip.Addr) bool { t.Fatal("called source policy"); return false }
	c.InterfaceAddrs = func() ([]netip.Addr, error) { t.Fatal("enumerated interfaces"); return nil, nil }
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.MarkBit = 3
	if !errors.Is(c.Validate(), ErrInvalid) {
		t.Fatal("accepted multiple mark bits before directory selection")
	}
}

func TestAutomaticResources(t *testing.T) {
	c := fixtureConfig()
	c.AllowSource = func(netip.Addr) bool { return true }
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestProbeCancelInterruptsRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		p := Probe{Exchange: func(_ context.Context, conn net.Conn) error {
			cancel()
			_, err := conn.Read(make([]byte, 1))
			return err
		}}
		if err := p.exchange(ctx, c, time.Now().Add(time.Hour)); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}
