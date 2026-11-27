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
	"testing"
	"time"
)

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
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "unshare", "-n", "--", testExecutable(t), "-test.run=^TestNetworkNamespace$", "-test.v", "-test.timeout=25s")
		cmd.Env = append(os.Environ(), "SOURCERETURN_PARENT_NS="+ns)
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("isolated test: %v\n%s", e, out)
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
		_, err = Open(t.Context(), systemReservation(dir))
		if err != nil {
			t.Fatal(err)
		}
		return // process exit leaves the active journal
	}
	inherited, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil || inherited != os.Getenv("SOURCERETURN_PARENT_NS") {
		t.Fatal("cannot confirm parent namespace", err)
	}
	testDualReturn(t, ns)
}

func testDualReturn(t *testing.T, ns string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	run := func(name string, args ...string) string {
		t.Helper()
		out, e := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%s %v: %s: %v", name, args, out, e)
		}
		return string(out)
	}
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "outside", "type", "veth", "peer", "name", "visitor")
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
	pid := startVisitor(ctx, t, run)

	cfg := systemReservation(t.TempDir())
	// Ordinary inbound connections from the same visitor are translated
	// to a different backend socket and must keep their normal reply route.
	run("nft", "add", "table", "inet", "ordinary")
	run("nft", "add", "chain", "inet", "ordinary", "in", "{ type nat hook prerouting priority dstnat; }")
	// Exercise an unrelated conntrack bit on every flow.
	run("nft", "add", "chain", "inet", "ordinary", "marks", "{ type filter hook postrouting priority mangle; }")
	run("nft", "add", "rule", "inet", "ordinary", "marks", "ct", "mark", "set", "ct", "mark", "|", "0x10")
	for _, ap := range cfg.DedicatedTargets {
		family := "ip"
		if ap.Addr().Is6() {
			family = "ip6"
		}
		ordinary := netip.AddrPortFrom(ap.Addr(), 8081)
		run("nft", "add", "rule", "inet", "ordinary", "in", family, "daddr", ap.Addr().String(), "tcp", "dport", "8082", "dnat", family, "to", ordinary.String())
	}
	before := run("nft", "-a", "list", "ruleset")
	testConnections(ctx, t, cfg, pid, run)
	testCrashRecovery(ctx, t, ns, cfg.StateDir)
	testConflictRevokes(ctx, t, cfg, run)
	if after := run("nft", "-a", "list", "ruleset"); after != before {
		t.Fatal("foreign firewall changed", after)
	}
	assertRoutingReleased(t, run)
}

func assertRoutingReleased(t *testing.T, run func(string, ...string) string) {
	t.Helper()
	for _, family := range []string{"-4", "-6"} {
		for _, kind := range []string{routeKind, "rule"} {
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

func testConnections(ctx context.Context, t *testing.T, cfg Reservation, pid string, run func(string, ...string) string) {
	t.Helper()
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	if _, err = Open(ctx, cfg); err == nil {
		t.Fatal("duplicate owner admitted")
	}
	if err = Recover(ctx, cfg.StateDir); err == nil {
		t.Fatal("recovery admitted with live owner")
	}
	for _, ap := range cfg.DedicatedTargets {
		testRoundTrip(ctx, t, d, ap, pid)
	}

	checkClose(t, d, nil)
	for _, family := range []string{"ipv4", "ipv6"} {
		if out := run("conntrack", "-L", "-f", family, "-p", "tcp", "--dport", "8080", "--mark", "16/20"); !strings.Contains(out, "dport=8080") {
			t.Fatalf("%s: unrelated mark lost: %s", family, out)
		}
	}
	if !errors.Is(d.Status(), net.ErrClosed) {
		t.Fatal(d.Status())
	}
}

func testCrashRecovery(ctx context.Context, t *testing.T, ns, dir string) {
	t.Helper()
	crash := exec.CommandContext(ctx, testExecutable(t), "-test.run=^TestNetworkNamespace$", "-test.timeout=5s")
	crash.Env = append(os.Environ(), "SOURCERETURN_CRASH_DIR="+dir, "SOURCERETURN_TEST_NS="+ns)
	if out, e := crash.CombinedOutput(); e != nil {
		t.Fatalf("crash helper: %v %s", e, out)
	}
	if _, err := os.Stat(filepath.Join(dir, returnJournal)); err != nil {
		t.Fatal(err)
	}
	if err := Recover(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, returnJournal)); !os.IsNotExist(err) {
		t.Fatal("journal retained", err)
	}
}

func checkClose(t *testing.T, c io.Closer, want error) {
	t.Helper()
	if err := c.Close(); !errors.Is(err, want) {
		t.Errorf("Close: got %v, want %v", err, want)
	}
}

func testConflictRevokes(ctx context.Context, t *testing.T, cfg Reservation, run func(string, ...string) string) {
	t.Helper()
	address := cfg.DedicatedTargets[1].Addr()
	listener, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	target, err := netip.ParseAddrPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg.DedicatedTargets = []netip.AddrPort{target}
	cfg.CheckInterval = 100 * time.Millisecond
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	run("ip", "-6", "route", "flush", "table", "10001")
	// Check through the same serialized readback used by the monitor.
	if _, err = d.host.check(ctx); err != nil {
		t.Fatal("restore route", err)
	}
	c, err := d.DialContext(ctx, netip.MustParseAddr("2001:db8::2"), target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	end, _ := ctx.Deadline()
	if err = c.SetDeadline(end); err != nil {
		t.Fatal(err)
	}
	run("ip", "-4", "rule", "add", priorityField, "200", "lookup", "main")
	if _, err = c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("live socket survived conflict", err)
	}
	if !errors.Is(d.Status(), ErrConflict) {
		t.Fatal("missing conflict status", d.Status())
	}
	checkClose(t, d, ErrConflict)
	if out := run("ip", "-4", "rule", "show", priorityField, "200"); !strings.Contains(out, "main") {
		t.Fatal("foreign rule removed", out)
	}
	run("ip", "-4", "rule", "del", priorityField, "200", "lookup", "main")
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

func startVisitor(ctx context.Context, t *testing.T, run func(string, ...string) string) string {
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
		t.Fatal("visitor namespace", err)
	}
	pid := strconv.Itoa(peer.Process.Pid)
	run("ip", "link", "set", "visitor", "netns", pid)
	enter := func(args ...string) {
		run("nsenter", append([]string{"-t", pid, "-n", "--"}, args...)...)
	}
	enter("ip", "link", "set", "lo", "up")
	enter("ip", "link", "set", "visitor", "up")
	enter("ip", "addr", "add", "192.0.2.2/24", "dev", "visitor")
	enter("ip", "-6", "addr", "add", "2001:db8::2/64", "dev", "visitor", "nodad")

	return pid
}

func testRoundTrip(ctx context.Context, t *testing.T, d *Dialer, ap netip.AddrPort, pid string) {
	t.Helper()
	network, source := "tcp4", "192.0.2.2"
	if ap.Addr().Is6() {
		network, source = "tcp6", "2001:db8::2"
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
	// Both connections from this visitor remain open during the ordinary round trip.
	testOrdinaryReply(ctx, t, pid, ap, ordinary, source)

	_ = server.Close()
	_ = c.Close()
}

func testOrdinaryReply(ctx context.Context, t *testing.T, pid string, ap netip.AddrPort, ordinary *net.TCPListener, source string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", testExecutable(t), "-test.run=^TestVisitorReply$", "-test.timeout=5s")
	cmd.Env = append(os.Environ(), "SOURCERETURN_VISITOR="+netip.AddrPortFrom(ap.Addr(), 8082).String())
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

func systemReservation(dir string) Reservation {
	return Reservation{StateDir: dir, Table: 10001, Priority: 200, MarkBit: 4, DedicatedTargets: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:8080"), netip.MustParseAddrPort("[2001:db8::1]:8080")}, AllowSource: func(a netip.Addr) bool {
		return a == netip.MustParseAddr("192.0.2.2") || a == netip.MustParseAddr("2001:db8::2")
	}}
}

func TestVisitorReply(t *testing.T) {
	dest := os.Getenv("SOURCERETURN_VISITOR")
	if dest == "" {
		t.Skip("visitor helper")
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
