//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/sourcereturn/netown"
)

func testLiveGuard(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	targets := c.DedicatedUDP
	c.DedicatedUDP = nil
	c.DedicatedTCP = c.DedicatedTCP[:1]
	c.CheckInterval = time.Hour
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	if err = d.SetTargets(ctx, Targets{DedicatedUDP: targets[:2]}); err != nil {
		t.Fatal(err)
	}
	if d.Resources().UDPGuardTable != guardName {
		t.Fatal(d.Resources())
	}
	if err = RemoveUDPGuard(ctx, c.StateDir); !errors.Is(err, ErrOwnerConflict) {
		t.Fatal("live removal", err)
	}
	testLivePorts(ctx, t, d, targets)
	run("nft", "delete", "table", "inet", guardName)
	if fixed, e := d.observe(ctx, true); e != nil {
		t.Fatal("repair", fixed, e)
	}
	// A reload may also land between the last monitor tick and Close.
	run("nft", "delete", "table", "inet", guardName)
	checkClose(t, d, nil)
	if status, e := InspectCleanup(c.StateDir); e != nil || status.Pending || status.Resources.UDPGuardTable != guardName {
		t.Fatal(status, e)
	}
	if out := run("nft", "-n", "list", "table", "inet", guardName); strings.Count(out, "udp sport") != len(targets) {
		t.Fatal(out)
	}
}

func testLivePorts(ctx context.Context, t *testing.T, d *Dialer, targets []netip.AddrPort) {
	t.Helper()
	var err error
	visitor := netip.AddrPortFrom(netip.MustParseAddr(clientIPv4), visitorPort)
	keep := newFlow(ctx, t, d, visitor, targets[1])
	revoke := newFlow(ctx, t, d, netip.AddrPortFrom(visitor.Addr(), visitorPort+1), targets[0])
	if err = d.SetTargets(ctx, Targets{DedicatedUDP: []netip.AddrPort{targets[1], visitor}}); !errors.Is(err, ErrNotLocal) {
		t.Fatal(err)
	}
	if _, err = revoke.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal("revoked flow", err)
	}
	if _, err = d.DialUDP(ctx, visitor, targets[0]); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked target", err)
	}
	if _, err = d.DialUDP(ctx, visitor, visitor); !errors.Is(err, ErrDenied) {
		t.Fatal("failed addition", err)
	}
	if err = d.SetTargets(ctx, Targets{DedicatedUDP: targets[1:]}); err != nil {
		t.Fatal(err)
	}
	srv := listenUDP(ctx, t, targets[1])
	defer checkClose(t, srv, nil)
	checkUDPRequest(t, keep, targets[1], srv, visitor, []byte("survived"))
	v6 := newFlow(ctx, t, d, netip.AddrPortFrom(netip.MustParseAddr(clientIPv6), visitorPort), targets[3])
	if err = d.SetTargets(ctx, Targets{DedicatedUDP: nil}); err != nil {
		t.Fatal(err)
	}
	if _, err = v6.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func testGuardReboot(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	j, err := inspectJournal(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, ns, _ := strings.Cut(j.Namespace, "/")
	j.Namespace = "00000000-0000-0000-0000-000000000000/" + ns
	var b bytes.Buffer
	if err = gob.NewEncoder(&b).Encode(j); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(c.StateDir, returnJournal), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// Even an exact copy of an earlier boot's table conveys no ownership.
	if err = Recover(ctx, c.StateDir); !errors.Is(err, ErrOwnerConflict) {
		t.Fatal("stale handles", err)
	}
	run("nft", "delete", "table", "inet", guardName)
	if err = Recover(ctx, c.StateDir); err != nil {
		t.Fatal(err)
	}
	if out := run("nft", "-n", "list", "table", "inet", guardName); strings.Count(out, "udp sport") != len(c.DedicatedUDP) {
		t.Fatal(out)
	}
}

func testGuardConflict(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	run("nft", "delete", "table", "inet", guardName)
	run("nft", "add", "table", "inet", guardName)
	before := run("nft", "-a", "list", "table", "inet", guardName)
	if _, err := Preview(ctx, c); !errors.Is(err, ErrOwnerConflict) {
		t.Fatal(err)
	}
	if _, err := Open(ctx, c); !errors.Is(err, ErrOwnerConflict) {
		t.Fatal(err)
	}
	if err := RemoveUDPGuard(ctx, c.StateDir); !errors.Is(err, ErrOwnerConflict) {
		t.Fatal(err)
	}
	if before != run("nft", "-a", "list", "table", "inet", guardName) {
		t.Fatal("changed foreign guard")
	}
	run("nft", "delete", "table", "inet", guardName)
	if err := Recover(ctx, c.StateDir); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := RemoveUDPGuard(ctx, c.StateDir); err != nil {
			t.Fatal(err)
		}
		if out := run("nft", "list", "ruleset"); strings.Contains(out, guardName) {
			t.Fatal(out)
		}
	}
}

func routerAddresses() [2]string { return [2]string{"192.0.2.1", "2001:db8::1"} }

func testGuardForwarding(ctx context.Context, t *testing.T, pid string, run func(string, ...string) string) {
	t.Helper()
	for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(path, []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run("ip", "link", "add", "inside", "type", "veth", "peer", "name", "client")
	run("ip", "link", "set", "inside", "up")
	run("ip", "addr", "add", "198.51.100.1/24", "dev", "inside")
	run("ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "inside", "nodad")
	sink := startPeer(ctx, t, run, "198.51.100.2/24", "2001:db8:1::2/64")
	for i, gw := range routerAddresses() {
		run("nsenter", "-t", pid, "-n", "--", "ip", netown.FamilyArg(i == 1), "route", "add", "default", "via", gw)
		run("nsenter", "-t", sink, "-n", "--", "ip", netown.FamilyArg(i == 1), "route", "add", "default", "via", []string{"198.51.100.1", "2001:db8:1::1"}[i])
	}
	run("nft", "add", "table", "inet", "errors")
	for i, chain := range []string{"before", "after"} {
		run("nft", "add", "chain", "inet", "errors", chain, "{ type filter hook postrouting priority "+[]string{"-10", "10"}[i]+"; }")
		for _, match := range []string{"icmp type destination-unreachable", "icmpv6 type destination-unreachable"} {
			run("nft", "add", "rule", "inet", "errors", chain, "oifname", "outside", "fib", "saddr", "type", "local", match, "counter")
		}
	}
	run("nsenter", "-t", pid, "-n", "--", "env", "SOURCERETURN_FORWARD=1", testExecutable(t), "-test.run=^TestForwardedUDP$", "-test.timeout=30s")
	out := run("nft", "list", "table", "inet", "errors")
	if strings.Count(out, "counter packets 1 ") != 2 || strings.Count(out, "counter packets 0 ") != 2 {
		t.Fatal("local ICMP", out)
	}
}

// Identical UDP ports cross the router to a third namespace. ECONNREFUSED
// proves that both the forwarded request and its ICMP reply passed the guard.
func TestForwardedUDP(t *testing.T) {
	if os.Getenv("SOURCERETURN_FORWARD") != "1" {
		t.Skip("requires the namespace peer environment")
	}
	for i, src := range []string{clientIPv4, clientIPv6} {
		local := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(src), wildcardPort))
		for j, dst := range []string{routerAddresses()[i], []string{"198.51.100.2", "2001:db8:1::2"}[i]} {
			remote := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(dst), closedPort))
			s, err := net.DialUDP(udpProtocol, local, remote)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = s.Write([]byte("probe")); err != nil {
				t.Fatal(err)
			}
			if j == 1 {
				if _, err = s.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNREFUSED) {
					t.Fatal(dst, err)
				}
			}
			checkClose(t, s, nil)
		}
	}
}

func crashAfterBatch(t *testing.T, dir string) {
	t.Helper()
	c := systemConfig(dir)
	c.CheckInterval = time.Hour
	c.DedicatedUDP = c.DedicatedTCP[:1]
	d, err := Open(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := d.host.(*linuxSourceHost)
	if !ok {
		t.Fatal("missing Linux owner")
	}
	h.mu.Lock()
	save := h.save
	h.save = func(j sourceJournal) error {
		// Persist intent, then lose the acknowledgement of the committed batch.
		if j.Next == nil {
			return syscall.EIO
		}
		return save(j)
	}
	h.mu.Unlock()
	if err = d.SetTargets(t.Context(), Targets{DedicatedUDP: c.DedicatedTCP}); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
}

func checkAdoptedGuard(ctx context.Context, t *testing.T, dir string) {
	t.Helper()
	var before, after sourceInspection
	plan := ipSourceObjects{}
	if err := plan.inspectNFT(ctx, &before); err != nil || before.guard == "" {
		t.Fatal("missing guard after crash", err)
	}
	xt := lanConfig(dir)
	xt.Firewall = legacySuffix
	if _, err := Open(ctx, xt); !errors.Is(err, ErrTargetConflict) {
		t.Fatal("retained guard", err)
	}
	c := systemConfig(dir)
	c.DedicatedUDP = c.DedicatedTCP
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	checkClose(t, d, nil)
	if err = plan.inspectNFT(ctx, &after); err != nil || before.guard != after.guard {
		t.Fatal("guard replaced during adoption", err)
	}
	if err = RemoveUDPGuard(ctx, dir); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveUDPGuardWithoutNFT(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if err := RemoveUDPGuard(t.Context(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
