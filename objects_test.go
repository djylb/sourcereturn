package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/lifecycle"
)

func fixtureReservation() Reservation {
	return Reservation{DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:80"), netip.MustParseAddrPort("[::1]:80")}}
}

const (
	fixtureOwned   = "owned"
	fixtureForeign = "foreign"
)

type returnFixture struct {
	now      sourceObjects
	conflict error
	log      []int
	fail     int
}

func (f *returnFixture) inspect(context.Context) (sourceInspection, error) {
	return sourceInspection{objects: f.now, conflict: f.conflict}, nil
}
func (f *returnFixture) add(_ context.Context, i int) error {
	if f.fail == i+1 {
		return fs.ErrPermission
	}
	f.now[i] = fixtureOwned
	f.log = append(f.log, i+1)
	return nil
}
func (*returnFixture) owns(_ int, s string) bool { return s == fixtureOwned }

func (f *returnFixture) remove(_ context.Context, i int, want string) error {
	if f.now[i] != want {
		return ErrConflict
	}
	f.now[i] = ""
	f.log = append(f.log, -i-1)
	return nil
}

func TestDialerRollback(t *testing.T) {
	ctx := t.Context()
	for failure := 1; failure <= len(sourceObjects{}); failure++ {
		f := &returnFixture{fail: failure}
		var persisted sourceJournal
		r := returnObjects{driver: f, state: sourceJournal{Config: fixtureReservation()}, save: func(j sourceJournal) error { persisted = j; return nil }}
		if _, err := r.install(ctx); err == nil {
			t.Fatal("injected failure passed")
		}
		// Simulate a restart using only persisted state.
		recovered := returnObjects{driver: f, state: persisted, save: r.save}
		if err := recovered.undo(ctx); err != nil {
			t.Fatal(err)
		}
		var want []int
		for i := 1; i < failure; i++ {
			want = append(want, i)
		}
		for i := failure - 1; i > 0; i-- {
			want = append(want, -i)
		}
		if f.now != (sourceObjects{}) || !slices.Equal(f.log, want) {
			t.Fatalf("step %d: %v, %v", failure, f.now, f.log)
		}
	}
}

func TestDialerRetainsForeignObjects(t *testing.T) {
	f := &returnFixture{now: sourceObjects{"", fixtureForeign, ""}}
	r := returnObjects{driver: f, state: sourceJournal{Config: fixtureReservation()}, save: func(sourceJournal) error { return nil }}
	ctx := t.Context()
	if _, err := r.install(ctx); err == nil || len(f.log) != 0 {
		t.Fatal("occupied priority modified", f.log)
	}
	f.now = sourceObjects{}
	if _, err := r.install(ctx); err != nil {
		t.Fatal(err)
	}
	f.now[returnRoute] = ""
	if restored, err := r.install(ctx); err != nil || !restored {
		t.Fatal("missing route was not restored", err)
	}
	f.now[returnNFT] = "external replacement"
	if _, err := r.install(ctx); err == nil {
		t.Fatal("replacement accepted")
	}
	if err := r.undo(ctx); err == nil || f.now != (sourceObjects{returnNFT: "external replacement"}) {
		t.Fatal("cleanup of replacement", f.now, err)
	}
	f.now[returnNFT] = ""
	if err := r.undo(ctx); err != nil {
		t.Fatal("cleanup retry", err)
	}
}

// Change an earlier identity between preflight and a later create's readback.
type replacedDuringInstall struct{ returnFixture }

func (f *replacedDuringInstall) add(ctx context.Context, i int) error {
	if i == returnRule {
		f.now[returnRoute] = fixtureForeign
	}
	return f.returnFixture.add(ctx, i)
}

func TestDialerConcurrentReplacement(t *testing.T) {
	f := new(replacedDuringInstall)
	r := returnObjects{driver: f, state: sourceJournal{Config: fixtureReservation()}, save: func(sourceJournal) error { return nil }}
	if _, err := r.install(t.Context()); err == nil || f.now[returnNFT] != "" {
		t.Fatal("installed over a concurrent route replacement", f.now, err)
	}
	if err := r.undo(t.Context()); err == nil || f.now != (sourceObjects{fixtureForeign, "", ""}) {
		t.Fatal("rollback failed to preserve the replacement", f.now, err)
	}
}

func TestReservation(t *testing.T) {
	cfg := Reservation{AllowSource: func(netip.Addr) bool { return false }, StateDir: t.TempDir(), Table: 12345, Priority: 200, MarkBit: 8, DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:80")}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*Reservation){
		func(c *Reservation) { c.Table = 254 }, func(c *Reservation) { c.Priority = 32766 },
		func(c *Reservation) { c.MarkBit = 3 }, func(c *Reservation) { c.DedicatedTargets = nil },
		func(c *Reservation) {
			c.DedicatedTargets = []netip.AddrPort{netip.MustParseAddrPort("[::ffff:127.0.0.1]:80")}
		},
	} {
		c := cfg
		bad(&c)
		if c.Validate() == nil {
			t.Fatalf("accepted invalid reservation %+v", c)
		}
	}
}

func TestDialerOwnershipAndMasks(t *testing.T) {
	p := ipSourceObjects{cfg: Reservation{Table: 10001, Priority: 200, MarkBit: 4, DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:80")}}, token: "00000007000000000000000000000000"}
	rule := `-4{"src":"all","priority":200,"fwmark":"0x4","fwmask":"0x4","table":"10001","protocol":"128","ipproto":"tcp"}`
	route := `-4{"type":"local","dst":"default","dev":"lo","table":"10001","metric":7,"scope":"254","protocol":"4","flags":[]}`
	table := `table inet sourcereturn_10001 { # handle 2
	comment "00000007000000000000000000000000"
	chain reply { # handle 1
	type route hook output priority -150; policy accept;
	ct direction original ct state new ip daddr 192.0.2.1 tcp dport 80 meta mark & 0x00000004 == 0x00000004 ct mark set ct mark | 0x00000004 # handle 2
	ct direction reply ip saddr 192.0.2.1 tcp sport 80 ct mark & 0x00000004 == 0x00000004 meta mark set meta mark | 0x00000004 # handle 3
	}
}
`
	for i, s := range map[int]string{returnRoute: route, returnRule: rule, returnNFT: table} {
		if !p.owns(i, s) {
			t.Fatalf("rejected owned %d", i)
		}
		if p.owns(i, s+s) {
			t.Fatalf("adopted extra objects %d", i)
		}
	}
	for _, change := range []string{"# handle 1", "# handle 2", "# handle 3"} {
		if p.owns(returnNFT, strings.ReplaceAll(table, change, "")) {
			t.Fatalf("adopted snapshot missing %s", change)
		}
	}
	// nft -n enables numeric symbols as well as numeric chain priority.
	numeric := strings.NewReplacer("direction original", "direction 0", "direction reply", "direction 1", "state new", "state 0x00000008", " == ", " ").Replace(table)
	if !p.owns(returnNFT, numeric) || p.owns(returnNFT, strings.Replace(numeric, "direction 1", "direction 0", 1)) {
		t.Fatal("numeric nft ownership changed original/reply semantics")
	}
	numericRoute := strings.ReplaceAll(strings.ReplaceAll(route, `"type":"local"`, `"type":"2"`), `"dst":"default"`, `"dst":"0.0.0.0/0"`)
	if !p.owns(returnRoute, numericRoute) || !p.owns(returnRule, strings.Replace(rule, `"ipproto":"tcp"`, `"ipproto":"6"`, 1)) {
		t.Fatal("ip -N numeric ownership")
	}
	if p.owns(returnNFT, strings.Replace(table, "tcp sport 80", "tcp sport 81", 1)) {
		t.Error("adopted changed nft rule")
	}
	for _, s := range []string{"ct mark set meta mark | 0x2", "ct mark set ct mark | 0x4", "meta mark & 0x4 == 4", "meta mark set 0x0", "meta mark set ct mark", "ct mark set ct mark & 0xfffffffb", "meta mark | 0x2 == 6", "ct mark ^ 0x2 == 6"} {
		if !nftMarkConflict(s, 4) {
			t.Errorf("missed overlapping mark in %q", s)
		}
	}
	for _, s := range []string{"ct mark set ct mark | 0x2", "ct mark set ct mark & 0xfffffffd", "meta mark & 0x2 == 2"} {
		if nftMarkConflict(s, 4) {
			t.Errorf("disjoint mark rejected in %q", s)
		}
	}
}

type socketHost struct {
	started chan struct{}
	peer    net.Conn
	closed  bool
}

func (*socketHost) check(context.Context) (bool, error) { return false, nil }
func (h *socketHost) close(context.Context) error       { h.closed = true; return nil }
func (h *socketHost) dial(ctx context.Context, _ netip.Addr, _ netip.AddrPort) (net.Conn, error) {
	if h.peer == nil {
		c, peer := net.Pipe()
		h.peer = peer
		return c, nil
	}
	close(h.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestDialerClosesPendingAndActiveDials(t *testing.T) {
	target := netip.MustParseAddrPort("8.31.0.2:80")
	source := netip.MustParseAddr("8.31.0.1")
	h := &socketHost{started: make(chan struct{})}
	s := Dialer{host: h, cfg: Reservation{AllowSource: func(a netip.Addr) bool { return a == source }, DedicatedTargets: []netip.AddrPort{target}}, scope: lifecycle.New(t.Context(), lifecycle.CancelOnError()), live: make(map[*sourceConn]struct{})}
	local := []netip.Addr{target.Addr(), netip.MustParseAddr("8.31.0.3")}
	readErr := io.ErrUnexpectedEOF
	s.cfg.InterfaceAddrs = func() ([]netip.Addr, error) { return local, readErr }
	if c, err := s.DialContext(t.Context(), source, target); c != nil || !errors.Is(err, readErr) || h.peer != nil {
		if c != nil {
			_ = c.Close()
		}
		if h.peer != nil {
			_ = h.peer.Close()
		}
		t.Fatalf("dial with unavailable interfaces: conn %v, err %v, host dialled %v", c, err, h.peer != nil)
	}
	s.cfg.InterfaceAddrs = func() ([]netip.Addr, error) { return local, nil }
	if conn, err := s.DialContext(t.Context(), netip.MustParseAddr("8.31.0.4"), target); !errors.Is(err, ErrDenied) || conn != nil {
		t.Fatal("denied source reached host", err)
	}
	active, err := s.DialContext(t.Context(), source, target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = active.Close(); _ = h.peer.Close() }()
	pending := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	if err = pending.Go("pending dial", func(ctx context.Context) error {
		c, e := s.DialContext(ctx, source, target)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(e, context.Canceled) {
			return fmt.Errorf("pending dial returned %w", e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	<-h.started
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	pending.CloseWhenIdle()
	if err = pending.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = h.peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("active socket remained after Close", err)
	}
	if c, e := s.DialContext(t.Context(), source, target); !errors.Is(e, net.ErrClosed) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatal("dial after Close", e)
	}
}

func TestDialerWithdrawsOnConflict(t *testing.T) {
	h := new(socketHost)
	s := Dialer{host: h, scope: lifecycle.New(t.Context(), lifecycle.CancelOnError())}
	conflict := ErrConflict
	s.withdraw(t.Context(), conflict)
	if !errors.Is(s.Status(), conflict) || !h.closed {
		t.Fatal("watcher failed to release host state and report conflict", s.Status())
	}
	if _, err := s.DialContext(t.Context(), netip.Addr{}, netip.AddrPort{}); !errors.Is(err, conflict) {
		t.Fatal("admission after conflict", err)
	}
}

func TestDialerLegacyReservations(t *testing.T) {
	for _, line := range []string{"-m mark --mark 0x2/0x2", "-j MARK --set-xmark 0x2/0x2", "-j CONNMARK --restore-mark --nfmask 0x2 --ctmask 0x2", "-j MARK --and-mark 0xfffffffd"} {
		if legacyMarkConflict(line, 4) {
			t.Errorf("disjoint rule %q", line)
		}
	}
	for _, line := range []string{"-j MARK --set-xmark 4/2", "-m mark --mark 0/4", "-j CONNMARK --restore-mark --nfmask 2", "-j MARK --and-mark 0xfffffffb", "-j MARK --set-mark 1"} {
		if !legacyMarkConflict(line, 4) {
			t.Errorf("missed rule %q", line)
		}
	}
	p := ipSourceObjects{cfg: Reservation{DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:80")}}}
	for _, line := range []string{"dnat to 192.0.2.2:80", "DNAT --to-destination 192.0.2.2", "dnat to ip daddr map @endpoints", "redirect to :80"} {
		if !p.dnatConflict(line) {
			t.Errorf("missed DNAT conflict %q", line)
		}
	}
	for _, line := range []string{"dnat to 192.0.2.1:80", "dnat to 192.0.2.2:443", "ct status dnat accept"} {
		if p.dnatConflict(line) {
			t.Errorf("disjoint DNAT %q", line)
		}
	}
}

func TestDialerInstallsOnlyPrivateObjects(t *testing.T) {
	p := ipSourceObjects{cfg: Reservation{Table: 10001, Priority: 200, MarkBit: 4, DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:80")}}, token: "00000007000000000000000000000000"}
	for _, verb := range []string{"add", "del"} {
		wantRoute := []string{"-4", routeKind, verb, "local", "default", "dev", "lo", "table", "10001", "proto", "static", "metric", "7"}
		wantRule := []string{"-4", "rule", verb, priorityField, "200", "fwmark", "0x4/0x4", "ipproto", "tcp", "lookup", "10001", "protocol", "128"}
		if !slices.Equal(p.ipArgs(returnRoute, verb), wantRoute) || !slices.Equal(p.ipArgs(returnRule, verb), wantRule) {
			t.Fatal("routing reservation", verb)
		}
	}
	script := p.nftScript()
	for line := range strings.Lines(script) {
		if !strings.Contains(line, " inet sourcereturn_10001 ") {
			t.Fatalf("outside owned nft table: %s", line)
		}
	}
	for _, expr := range []string{"create table inet sourcereturn_10001", "type route hook output", "ct direction original ct state new ip daddr 192.0.2.2 tcp dport 80", "ct mark set ct mark | 0x4", "ct direction reply ip saddr 192.0.2.2 tcp sport 80", "meta mark set meta mark | 0x4"} {
		if !strings.Contains(script, expr) {
			t.Errorf("missing %q", expr)
		}
	}
}

func TestDialerLostAcknowledgement(t *testing.T) {
	ctx := t.Context()
	for _, object := range []string{fixtureOwned, "replaced"} {
		f := &returnFixture{now: sourceObjects{fixtureOwned, object, ""}}
		// The durable intent preceded creation of the rule. A crash
		// between creation and readback left its result indeterminate.
		r := returnObjects{driver: f, state: sourceJournal{Pending: returnRule + 1, Owned: sourceObjects{fixtureOwned, "", ""}}, save: func(sourceJournal) error { return nil }}
		err := r.undo(ctx)
		if object == fixtureOwned {
			if err != nil || f.now != (sourceObjects{}) {
				t.Fatal("unacknowledged creation", f.now, err)
			}
		} else if err == nil || f.now != (sourceObjects{"", "replaced", ""}) {
			t.Fatal("foreign replacement", f.now, err)
		}
	}
}

func TestDialerUndoBesideNewDNAT(t *testing.T) {
	ctx := t.Context()
	f := &returnFixture{}
	r := returnObjects{driver: f, state: sourceJournal{Config: fixtureReservation()}, save: func(sourceJournal) error { return nil }}
	if _, err := r.install(ctx); err != nil {
		t.Fatal(err)
	}
	r.state.Active = true
	f.conflict = ErrConflict
	if _, err := r.install(ctx); err == nil {
		t.Fatal("admitted beside new DNAT")
	}
	pending := fs.ErrPermission
	clearMarks := func(verified bool) error {
		if verified {
			t.Fatal("authorized modifying an ambiguous connection mark")
		}
		return pending
	}
	if err := r.release(ctx, clearMarks); !errors.Is(err, pending) {
		t.Fatal(err)
	}
	if f.now != (sourceObjects{}) || !r.state.Active {
		t.Fatal("private routing remained or pending cleanup was forgotten", f.now)
	}
	f.conflict = nil
	// Even without that foreign rule, already removed owned objects
	// cannot be used as proof that a still marked flow is ours.
	if err := r.release(ctx, clearMarks); !errors.Is(err, pending) {
		t.Fatal(err)
	}
	if err := r.release(ctx, func(bool) error { return nil }); err != nil || r.state.Active {
		t.Fatal("expiry failed to finish cleanup", err)
	}
}

func TestDialerReadsPrivateTableDespiteForeignConflict(t *testing.T) {
	p := ipSourceObjects{cfg: Reservation{Table: 123, MarkBit: 4, DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:80")}}}
	own := "table inet sourcereturn_123 { # handle 1\n}\n"
	for _, rule := range []string{"dnat to 192.0.2.1:80", "meta mark set 4"} {
		external := "table inet external { # handle 2\n chain main { # handle 1\n " + rule + " # handle 3\n }\n}\n"
		for _, raw := range []string{own + external, external + own} {
			var observed sourceInspection
			p.readNFT(raw, &observed)
			if observed.objects[returnNFT] != own || observed.conflict == nil {
				t.Fatalf("readback beside external rule: %+v", observed)
			}
		}
	}
}
