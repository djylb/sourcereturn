//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/sourcereturn/netown"
)

const (
	updatesSuite   = "updates"
	reviewSuite    = "review"
	forgetSuite    = "forget"
	addressSuite   = "address"
	collisionSuite = "collision"
	reloadSuite    = "reload"
	guardSuite     = "guard"
	nftTool        = "nft"
	lanSuite       = "lan"
	ruleKind       = "rule"
	clientIPv4     = "192.0.2.2"
	clientIPv6     = "2001:db8::2"
)

// SOURCERETURN_NETNS=1 enables these tests, as root and in network namespaces of
// their own. They need ip, conntrack, nft, both variants of the iptables tools,
// ss, unshare, nsenter and nstat, and descriptors for 2048 flows.
// SOURCERETURN_BENCH=1 with -v also compares plain and transparent UDP.
//
// The parent only launches unshare. Check its namespace inode again inside
// the child before allowing any route, firewall, or sysctl operation.
func TestNetworkNamespace(t *testing.T) {
	if os.Getenv("SOURCERETURN_NETNS") != "1" {
		t.Skip("enable with SOURCERETURN_NETNS=1")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SOURCERETURN_PARENT_NS") == "" {
		for _, suite := range []string{"tcp", "udp", guardSuite, lanSuite, bareSuite, churnSuite, reviewSuite, updatesSuite, mappedSuite, reloadSuite, "xt-legacy", "xt-nft", forgetSuite, addressSuite, collisionSuite} {
			t.Run(suite, func(t *testing.T) { runIsolated(t, ns, suite) })
		}
		return
	}
	if ns == os.Getenv("SOURCERETURN_PARENT_NS") {
		t.Fatal("network namespace was not isolated")
	}
	// The re-executed crash helper never mutates a namespace outside this test.
	if dir := os.Getenv("SOURCERETURN_CRASH_DIR"); dir != "" {
		if ns != os.Getenv("SOURCERETURN_TEST_NS") {
			t.Fatal("unexpected crash helper namespace")
		}
		if os.Getenv("SOURCERETURN_SUITE") == lanSuite {
			crashForwarded(t, dir)
			return
		}
		crashAfterBatch(t, dir)
		return // process exit leaves the active journal
	}
	inherited, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil || inherited != os.Getenv("SOURCERETURN_PARENT_NS") {
		t.Fatal("cannot confirm parent namespace", err)
	}
	runSuite(t, ns, os.Getenv("SOURCERETURN_SUITE"))
}

func runSuite(t *testing.T, ns, suite string) {
	t.Helper()
	switch {
	case suite == lanSuite:
		testForwarded(t, ns)
	case strings.HasPrefix(suite, "xt-"):
		testXT(t, ns, suite)
	case suite == mappedSuite:
		testTranslation(t)
	case suite == forgetSuite:
		testForget(t)
	case suite == addressSuite:
		testAddresses(t)
	case suite == collisionSuite:
		testCollision(t)
	case suite == reloadSuite:
		testReload(t)
	case suite == updatesSuite:
		testTargetUpdates(t)
	case suite == bareSuite:
		testLimitedKernel(t, ns)
	case suite == churnSuite:
		testChurn(t)
	case suite == reviewSuite:
		testLANReview(t, ns)
	default:
		testDualReturn(t, ns)
	}
}

func runIsolated(t *testing.T, ns, suite string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	requireIsolation(ctx, t)
	cmd := exec.CommandContext(ctx, "unshare", "-n", "--", testExecutable(t), "-test.run=^TestNetworkNamespace$", "-test.v", "-test.timeout=120s", "-test.benchtime=10000x")
	cmd.Env = append(os.Environ(), "SOURCERETURN_PARENT_NS="+ns, "SOURCERETURN_SUITE="+suite)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("isolated test: %v\n%s", e, out)
	} else {
		t.Log(string(out))
	}
}

func namespaceRunner(ctx context.Context, t *testing.T) func(string, ...string) string {
	t.Helper()
	return func(name string, args ...string) string {
		t.Helper()
		out, e := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%s %v: %s: %v", name, args, out, e)
		}
		return string(out)
	}
}

func testDualReturn(t *testing.T, ns string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	run("ip", "link", "set", "lo", "up")
	isolated := fixtureConfig()
	isolated.AllowSource = func(netip.Addr) bool { return true }
	if p, err := Preview(ctx, isolated); !errors.Is(err, ErrNoRoute) || !errors.Is(p.Families[0].Err, ErrNoRoute) || !errors.Is(p.Families[1].Err, ErrNoRoute) {
		t.Fatal("no unicast paths", p, err)
	}
	run("ip", "link", "add", "outside", "type", "veth", "peer", "name", "client")
	run("ip", "link", "set", "outside", "up")
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "outside")
	run("ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "outside", "nodad")
	// A fresh namespace may inherit strict host defaults. Only change the
	// test namespace's loopback RPF so the topology permits asymmetric TCP.
	for _, name := range []string{"all", "lo"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pid := startPeer(ctx, t, run, "192.0.2.2/24", "2001:db8::2/64")

	cfg := systemConfig(t.TempDir())
	configureOrdinary(cfg, run)
	switch os.Getenv("SOURCERETURN_SUITE") {
	case "tcp":
		testTCP(ctx, t, cfg, pid, run)
	case "udp":
		testUDP(ctx, t, udpFixture(t, run), run)
	case guardSuite:
		testCrashRecovery(ctx, t, ns, cfg.StateDir)
		c := udpFixture(t, run)
		testLiveGuard(ctx, t, c, run)
		testGuardReboot(ctx, t, c, run)
		testGuardForwarding(ctx, t, pid, run)
		testGuardConflict(ctx, t, c, run)
	default:
		t.Fatal("unknown isolated suite")
	}
}

func testTCP(ctx context.Context, t *testing.T, cfg Config, pid string, run func(string, ...string) string) {
	t.Helper()
	before := run("nft", "-a", "list", "ruleset")
	testSelection(ctx, t, run)
	testPreviewTargets(ctx, t, cfg)
	testChangedRoutes(ctx, t, cfg, run)
	testConnections(ctx, t, cfg, pid, run)
	testFirewallReload(ctx, t, cfg, run)
	testConflictRevokes(ctx, t, cfg, run)
	if after := run("nft", "-a", "list", "ruleset"); after != before {
		t.Fatal("foreign firewall changed", after)
	}
	assertRoutingReleased(t, run)
}

func assertRoutingReleased(t *testing.T, run func(string, ...string) string) {
	t.Helper()
	for _, family := range []string{"-4", "-6"} {
		for _, kind := range []string{routeKind, ruleKind} {
			args := []string{family, kind, "show"}
			if kind == routeKind {
				args = append(args, "table", "all")
			}
			if out := run("ip", args...); strings.Contains(out, "10001") {
				t.Fatal("retained routing object", out)
			}
		}
	}
}

func testConnections(ctx context.Context, t *testing.T, cfg Config, pid string, run func(string, ...string) string) {
	t.Helper()
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	if p, e := Preview(ctx, cfg); !errors.Is(e, ErrOwnerConflict) || !errors.Is(e, ErrCleanupRequired) || !p.Cleanup.Marks || len(p.Cleanup.Objects) != len(sourceObjects{})-2 {
		t.Fatal("live owner preview", p, e)
	}
	if _, err = Open(ctx, cfg); err == nil {
		t.Fatal("duplicate owner admitted")
	}
	if err = Recover(ctx, cfg.StateDir); err == nil {
		t.Fatal("recovery admitted with live owner")
	}
	for _, ap := range cfg.DedicatedTCP {
		testRoundTrip(ctx, t, d, ap, pid)
	}

	checkClose(t, d, nil)
	for _, family := range []string{ipv4Name, ipv6Name} {
		if out := run("conntrack", "-L", "-f", family, "-p", "tcp", "--dport", "8080", "--mark", "16/20"); !strings.Contains(out, "dport=8080") {
			t.Fatalf("%s: unrelated mark lost: %s", family, out)
		}
	}
	if !errors.Is(d.Err(), net.ErrClosed) {
		t.Fatal(d.Err())
	}
}

func testCrashRecovery(ctx context.Context, t *testing.T, ns, dir string) {
	t.Helper()
	crash := exec.CommandContext(ctx, testExecutable(t), "-test.run=^TestNetworkNamespace$", "-test.timeout=30s")
	crash.Env = append(os.Environ(), "SOURCERETURN_CRASH_DIR="+dir, "SOURCERETURN_TEST_NS="+ns)
	if out, e := crash.CombinedOutput(); e != nil {
		t.Fatalf("crash helper: %v %s", e, out)
	}
	if _, err := os.Stat(filepath.Join(dir, returnJournal)); err != nil {
		t.Fatal(err)
	}
	if p, e := Preview(ctx, systemConfig(dir)); !errors.Is(e, ErrCleanupRequired) || !p.Cleanup.Pending {
		t.Fatal("preview recovered owner", p, e)
	}
	checkAdoptedGuard(ctx, t, dir)
	if err := Recover(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if status, err := InspectCleanup(dir); err != nil || status.Pending || status.Resources != systemConfig(dir).resources() {
		t.Fatal(status, err)
	}
}

func checkClose(t *testing.T, c io.Closer, want error) {
	t.Helper()
	if err := c.Close(); !errors.Is(err, want) {
		t.Errorf("Close: got %v, want %v", err, want)
	}
}

func testConflictRevokes(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	address := cfg.DedicatedTCP[1].Addr()
	listener, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	target := netip.MustParseAddrPort(listener.Addr().String())
	cfg.DedicatedTCP = []netip.AddrPort{target}
	cfg.CheckInterval = 100 * time.Millisecond
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	run("ip", "-6", "route", "flush", "table", "10001")
	// Check through the same serialized readback used by the monitor.
	if _, err = d.observe(ctx, true); err != nil {
		t.Fatal("restore route", err)
	}
	c, err := d.DialContext(ctx, netip.MustParseAddr(clientIPv6), target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	end, _ := ctx.Deadline()
	if err = c.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	assertRevoked := observeBackend(t, listener, end, target, run)
	run("ip", "-4", "rule", "add", netown.PriorityField, "200", "lookup", "main")
	if _, err = c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("live socket survived conflict", err)
	}
	if !errors.Is(d.Err(), ErrConflict) {
		t.Fatal("missing conflict status", d.Err())
	}
	checkClose(t, d, ErrConflict)
	if status, e := InspectCleanup(cfg.StateDir); e != nil || !status.Pending || !status.Marks || d.CleanupErr() == nil {
		t.Fatal("missing pending cleanup", status, e)
	}
	assertRevoked()
	if out := run("ip", "-4", "rule", "show", netown.PriorityField, "200"); !strings.Contains(out, "main") {
		t.Fatal("foreign rule removed", out)
	}
	run("ip", "-4", "rule", "del", netown.PriorityField, "200", "lookup", "main")
	// Model expiry of just this test connection, without waiting for TCP timers.
	run("conntrack", "-D", "-f", "ipv6", "-p", "tcp", "--orig-dst", address.String(), "--dport", strconv.Itoa(int(target.Port())), "--mark", "4/4")
	checkClose(t, d, nil)
}

func testExecutable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func startPeer(ctx context.Context, t *testing.T, run func(string, ...string) string, v4, v6 string) string {
	t.Helper()
	peer := exec.CommandContext(ctx, "unshare", "-n", "--", "sh", "-c", "echo ready; exec cat >/dev/null")
	input, err := peer.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	ready, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close(); _ = peer.Wait() })
	var result [6]byte
	if _, err = io.ReadFull(ready, result[:]); err != nil || string(result[:]) != "ready\n" {
		t.Fatal("client namespace", err)
	}
	pid := strconv.Itoa(peer.Process.Pid)
	run("ip", "link", "set", "client", "netns", pid)
	enter := func(args ...string) {
		run("nsenter", append([]string{"-t", pid, "-n", "--"}, args...)...)
	}
	enter("ip", "link", "set", "lo", "up")
	enter("ip", "link", "set", "client", "up")
	enter("ip", "addr", "add", v4, "dev", "client")
	enter("ip", "-6", "addr", "add", v6, "dev", "client", "nodad")

	return pid
}

func testRoundTrip(ctx context.Context, t *testing.T, d *Dialer, ap netip.AddrPort, pid string) {
	t.Helper()
	network, source := "tcp4", clientIPv4
	if ap.Addr().Is6() {
		network, source = "tcp6", clientIPv6
	}
	serve := func(port uint16) *net.TCPListener {
		t.Helper()
		l, e := net.ListenTCP(network, net.TCPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr(), port)))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = l.Close() })
		end, _ := ctx.Deadline()
		if e = l.SetDeadline(end); e != nil {
			t.Fatal(e)
		}
		return l
	}
	dedicated, ordinary := serve(ap.Port()), serve(8081)
	c, e := d.DialContext(ctx, netip.MustParseAddr(source), ap)
	if e != nil {
		t.Fatal(e)
	}
	server, e := dedicated.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	if peerIP(t, server) != netip.MustParseAddr(source) {
		t.Fatal("unexpected transparent peer", server.RemoteAddr())
	}
	end, _ := ctx.Deadline()
	if e = c.SetDeadline(end); e != nil {
		t.Fatal(e)
	}
	if _, e = server.Write([]byte("T")); e != nil {
		t.Fatal(e)
	}
	var marker [1]byte
	if _, e = io.ReadFull(c, marker[:]); e != nil || marker[0] != 'T' {
		t.Fatal("transparent reply", e)
	}
	// Both connections from this client remain open during the ordinary round trip.
	testOrdinaryReply(ctx, t, pid, ap, ordinary, source)

	_ = server.Close()
	_ = c.Close()
}

func testOrdinaryReply(ctx context.Context, t *testing.T, pid string, ap netip.AddrPort, ordinary *net.TCPListener, source string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", testExecutable(t), "-test.run=^TestClientReply$", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), "SOURCERETURN_CLIENT="+netip.AddrPortFrom(ap.Addr(), 8082).String())
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	conn, e := ordinary.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	if peerIP(t, conn) != netip.MustParseAddr(source) {
		t.Fatal("unexpected DNAT peer", conn.RemoteAddr())
	}
	if _, e = conn.Write([]byte("D")); e != nil {
		t.Fatal(e)
	}
	_ = conn.Close()
	if e = cmd.Wait(); e != nil {
		t.Fatal(output.String(), e)
	}
}

func peerIP(t *testing.T, c net.Conn) netip.Addr {
	t.Helper()
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		t.Fatal(c.RemoteAddr())
	}
	return peer.AddrPort().Addr().Unmap()
}

func systemConfig(dir string) Config {
	return Config{StateDir: dir, Table: 10001, Priority: 200, MarkBit: 4, DedicatedTCP: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:8080"), netip.MustParseAddrPort("[2001:db8::1]:8080")}, AllowSource: func(a netip.Addr) bool {
		return a == netip.MustParseAddr(clientIPv4) || a == netip.MustParseAddr(clientIPv6)
	}}
}

func TestClientReply(t *testing.T) {
	dest := os.Getenv("SOURCERETURN_CLIENT")
	if dest == "" {
		t.Skip("requires the namespace peer environment")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "tcp", dest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	end, _ := ctx.Deadline()
	if err = c.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	var marker [1]byte
	if _, err = io.ReadFull(c, marker[:]); err != nil || marker[0] != 'D' {
		t.Fatal("ordinary reply", err)
	}
}

// A peer across a veth models a separate container stack. A listener
// sharing this namespace is reachable directly (see testRoundTrip).
func testPreviewTargets(ctx context.Context, t *testing.T, cfg Config) {
	t.Helper()
	cfg.DedicatedTCP = append(cfg.DedicatedTCP, netip.MustParseAddrPort("192.0.2.2:8080"))
	cfg.AllowSource = func(netip.Addr) bool { return true }
	v4 := netip.MustParseAddr(clientIPv4)
	v6 := netip.MustParseAddr(clientIPv6)
	p, err := Preview(ctx, cfg, v4, v6, netip.MustParseAddr("198.51.100.9"))
	if !errors.Is(err, ErrNoRoute) || !errors.Is(err, ErrNotLocal) || len(p.Families) != 2 || p.Families[1].Err != nil || p.Families[0].Targets[0].Err != nil || !errors.Is(p.Families[0].Targets[2].Err, ErrNotLocal) {
		t.Fatal("per-source and namespace checks", p, err)
	}
	if _, err = Open(ctx, cfg); !errors.Is(err, ErrNotLocal) {
		t.Fatal("accepted separate stack", err)
	}
	const path = "/proc/sys/net/ipv4/conf/lo/rp_filter"
	if err = os.WriteFile(path, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err = Preview(ctx, cfg, v4, v6)
	if !errors.Is(err, ErrStrictRPF) || p.Families[1].Err != nil {
		t.Fatal(p, err)
	}
	if err = os.WriteFile(path, []byte("0"), 0600); err != nil {
		t.Fatal(err)
	}
}

func testSelection(ctx context.Context, t *testing.T, run func(string, ...string) string) {
	t.Helper()
	c := systemConfig(filepath.Join(t.TempDir(), "state"))
	c.Table, c.Priority, c.MarkBit = 0, 0, 0
	c.Reserved = Reservations{Tables: []uint32{1}, Priorities: []uint32{1}, MarkMask: 1}
	run("ip", "-6", "rule", "add", "priority", "2", "fwmark", "2/2", "lookup", "2")
	run("ip", "-4", "route", "add", "blackhole", "default", "table", "3")
	run("nft", "add", "table", "inet", "sourcereturn_4")
	run("nft", "add", "chain", "inet", "sourcereturn_4", "other")
	run("nft", "add", "rule", "inet", "sourcereturn_4", "other", "meta", "mark", "set", "meta", "mark", "|", "4")
	before := run("nft", "-a", "list", "ruleset")
	p, err := Preview(ctx, c, netip.MustParseAddr(clientIPv4), netip.MustParseAddr(clientIPv6))
	if err != nil || p.Resources.Table < 5 || p.Resources.Priority != 3 || p.Resources.MarkBit != 1<<29 {
		t.Fatal(p, err)
	}
	if _, err = os.Stat(c.StateDir); !errors.Is(err, os.ErrNotExist) || run("nft", "-a", "list", "ruleset") != before {
		t.Fatal("preview mutated state", err)
	}
	for _, tc := range []struct {
		table, priority, mark uint32
		reason                ReasonError
	}{
		{2, 0, 0, ErrTableInUse}, {3, 0, 0, ErrTableInUse}, {4, 0, 0, ErrTableInUse}, {0, 2, 0, ErrPriorityInUse}, {0, 0, 1, ErrMarkInUse}, {0, 0, 2, ErrMarkInUse}, {0, 0, 4, ErrMarkInUse}, {0, 0, 16, ErrMarkInUse},
	} {
		pinned := c
		pinned.Table, pinned.Priority, pinned.MarkBit = tc.table, tc.priority, tc.mark
		if _, err = Open(ctx, pinned); !errors.Is(err, tc.reason) || !errors.Is(err, ErrConflict) {
			t.Fatal(tc, err)
		}
	}
	d, err := Open(ctx, c)
	if err != nil || d.Resources() != p.Resources {
		t.Fatal(p, err)
	}
	checkClose(t, d, nil)
	run("ip", "-6", "rule", "del", "priority", "2", "fwmark", "2/2", "lookup", "2")
	run("ip", "-4", "route", "del", "blackhole", "default", "table", "3")
	run("nft", "delete", "table", "inet", "sourcereturn_4")
	c.Reserved = Reservations{}
	d, err = Open(ctx, c)
	if err != nil || d.Resources() != p.Resources {
		t.Fatal("allocation changed when lower numbers became available", err)
	}
	checkClose(t, d, nil)
	c.Reserved.MarkMask = p.Resources.MarkBit
	d, err = Open(ctx, c)
	if err != nil || d.Resources().MarkBit == p.Resources.MarkBit || d.Resources().Table != p.Resources.Table {
		t.Fatal("reused blocked choice", err)
	}
	checkClose(t, d, nil)
}

func testFirewallReload(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	run("nft", "add", "table", "inet", "foreign")
	run("nft", "add", "chain", "inet", "foreign", "marks")
	cfg.CheckInterval = 100 * time.Millisecond
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	run("nft", "flush", "table", "inet", "foreign")
	run("nft", "add", "rule", "inet", "foreign", "marks", "ct", "mark", "set", "ct", "mark", "|", "4")
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-d.Done():
	}
	if !errors.Is(d.Err(), ErrMarkInUse) || !strings.Contains(run("nft", "list", "table", "inet", "foreign"), "ct mark set") {
		t.Fatal("reload ownership", d.Err())
	}
	run("nft", "delete", "table", "inet", "foreign")
}

func requireIsolation(ctx context.Context, t *testing.T) {
	t.Helper()
	for _, name := range []string{"unshare", "nsenter", "ip", nftTool, "conntrack", "nstat"} {
		if _, e := exec.LookPath(name); e != nil {
			t.Fatalf("isolated test requires %s", name)
		}
	}
	probe := exec.CommandContext(ctx, "unshare", "-n", "--", "true")
	probe.Env = append(os.Environ(), "LC_ALL=C")
	if out, e := probe.CombinedOutput(); e != nil {
		if strings.Contains(string(out), "Operation not permitted") || errors.Is(e, os.ErrPermission) {
			t.Fatal("cannot create a network namespace")
		}
		t.Fatalf("namespace probe: %s: %v", out, e)
	}
}

func observeBackend(t *testing.T, listener *net.TCPListener, end time.Time, target netip.AddrPort, run func(string, ...string) string) func() {
	t.Helper()
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if err = server.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	run("nft", "add", "table", "inet", "observe")
	run("nft", "add", "chain", "inet", "observe", "out", "{ type filter hook postrouting priority 20; }")
	run("nft", "add", "rule", "inet", "observe", "out", "oifname", "outside", "tcp", "sport", strconv.Itoa(int(target.Port())), "counter")
	return func() {
		t.Helper()
		if _, err = server.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatal("backend survived revocation", err)
		}
		if _, err = server.Write([]byte("late")); err == nil {
			t.Fatal("late send accepted")
		}
		if out := run("nft", "list", "table", "inet", "observe"); !strings.Contains(out, "counter packets 0 bytes 0") {
			t.Fatal("reply escaped", out)
		}
		run("nft", "delete", "table", "inet", "observe")
	}
}

func configureOrdinary(cfg Config, run func(string, ...string) string) {
	// Ordinary inbound connections from the same client are translated
	// to a different backend socket and must keep their normal reply route.
	run("nft", "add", "table", "inet", "ordinary")
	run("nft", "add", "chain", "inet", "ordinary", "in", "{ type nat hook prerouting priority dstnat; }")
	// Exercise an unrelated conntrack bit on every flow.
	run("nft", "add", "chain", "inet", "ordinary", "marks", "{ type filter hook postrouting priority mangle; }")
	run("nft", "add", "rule", "inet", "ordinary", "marks", "ct", "mark", "set", "ct", "mark", "|", "0x10")
	for _, ap := range cfg.DedicatedTCP {
		family := "ip"
		if ap.Addr().Is6() {
			family = "ip6"
		}
		ordinary := netip.AddrPortFrom(ap.Addr(), 8081)
		run("nft", "add", "rule", "inet", "ordinary", "in", family, "daddr", ap.Addr().String(), "tcp", "dport", "8082", "dnat", family, "to", ordinary.String())
	}
}

// Suppress periodic restoration so each dial observes the precise change.
func testChangedRoutes(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	c.CheckInterval = time.Hour
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	for i, src := range []string{clientIPv4, clientIPv6} {
		family := netown.FamilyArg(i == 1)
		denied := func() {
			t.Helper()
			if _, e := d.DialContext(ctx, netip.MustParseAddr(src), c.DedicatedTCP[i]); !errors.Is(e, ErrNoRoute) {
				t.Fatal("changed route accepted", src, e)
			}
		}
		run("ip", family, "route", "add", "blackhole", src)
		denied()
		run("ip", family, "route", "del", "blackhole", src)
		run("ip", family, "route", "flush", "table", "10001")
		denied()
		if _, err = d.observe(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
}
