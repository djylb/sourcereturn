//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/sourcereturn/netown"
)

func lanConfig(dir string) Config {
	targets := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:9000"), netip.MustParseAddrPort("[2001:db8:1::2]:9000")}
	return Config{StateDir: dir, Forwarded: []Forwarded{{Interface: "lan0", TCP: targets, UDP: targets}}, AllowSource: func(netip.Addr) bool { return true }, CheckInterval: time.Hour}
}

func TestForwardedConfig(t *testing.T) {
	cfg := lanConfig("")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Forwarded[0].Interface = "" }, func(c *Config) { c.Forwarded[0].Interface = "lan*" },
		func(c *Config) { c.Forwarded[0].Interface = "lo" }, func(c *Config) { c.DedicatedUDP = c.Forwarded[0].UDP },
		func(c *Config) { c.Forwarded[0].TCP = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:80")} },
	} {
		c := lanConfig("")
		change(&c)
		if !errors.Is(c.Validate(), ErrInvalid) {
			t.Fatal("accepted invalid endpoints", c)
		}
	}
}

// Run only under the namespace harness. The peer has no proxy settings.
func testForwarded(t *testing.T, ns string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	pid := setupLAN(ctx, t, run)
	before := run("nft", "-a", "list", "ruleset")
	cfg := lanConfig(t.TempDir())
	sources := []netip.Addr{netip.MustParseAddr(clientIPv4), netip.MustParseAddr(clientIPv6)}
	if _, err := Preview(ctx, cfg, sources...); err != nil {
		t.Fatal(err)
	}
	crash := exec.CommandContext(ctx, testExecutable(t), "-test.run=^TestNetworkNamespace$", "-test.timeout=30s")
	crash.Env = append(os.Environ(), "SOURCERETURN_CRASH_DIR="+cfg.StateDir, "SOURCERETURN_TEST_NS="+ns)
	if out, e := crash.CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	if out := run("nft", "list", "ruleset"); strings.Count(out, " . 42000 timeout 10m expires ") != 2 {
		t.Fatal("live entries after crash", out)
	}
	if status, e := InspectCleanup(cfg.StateDir); e != nil || !status.Pending || status.Marks {
		t.Fatal(status, e)
	}
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err, run("nft", "-asn", "list", "ruleset"))
	}
	defer checkClose(t, d, nil)
	res := d.Resources()
	rewriteMarks(run)
	interceptUDP(ctx, t, run)
	if res.Table == 1 || res.Priority == 1 || res.MarkBit&3 != 0 || res.UDPGuardTable != "" {
		t.Fatal(res)
	}
	for i, src := range sources {
		testForwardedFamily(ctx, t, d, run, ns, pid, i, src)
	}
	checkClose(t, d, nil)
	run("nft", "delete", "table", "inet", "overwrite")
	for _, af := range []string{"-4", "-6"} {
		run("ip", af, "rule", "del", "priority", "1637", "fwmark", "0x4a5", "lookup", "2639")
	}
	if after := run("nft", "-a", "list", "ruleset"); after != before {
		t.Fatal("changed external firewall", after)
	}
	testRouteConflict(ctx, t, cfg, run)
	testMixedPlan(ctx, t, cfg, run)
	testProxyRestart(ctx, t, cfg, run)
}

func testProxyRestart(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	live, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	run("nft", "add", "rule", "inet", "foreign", "pre", "meta", "mark", "set", "0x4a5")
	if _, err = live.observe(ctx, true); err != nil {
		t.Fatal(err)
	}
	checkClose(t, live, nil)
	if _, err = Preview(ctx, cfg); err != nil {
		t.Fatal(err)
	}
}

func testForwardedFamily(ctx context.Context, t *testing.T, d *Dialer, run func(string, ...string) string, ns, pid string, i int, src netip.Addr) {
	t.Helper()
	cfg := d.cfg
	target := cfg.Forwarded[0].TCP[i]
	var err error
	if _, err = d.DialContext(ctx, target.Addr().Next(), target); !errors.Is(err, ErrDenied) {
		t.Fatal("on-link source", err)
	}
	if _, err = d.DialContext(ctx, src, cfg.Forwarded[0].TCP[1-i]); !errors.Is(err, ErrDenied) {
		t.Fatal("cross family", err)
	}
	visitor := netip.AddrPortFrom(src, 42000)
	flow, e := d.DialUDP(ctx, visitor, target)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = d.DialUDP(ctx, visitor, target); !errors.Is(e, ErrPortInUse) {
		t.Fatal("duplicate", e)
	}
	if _, e = flow.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(cfg.Forwarded[0].UDP[1-i])); !errors.Is(e, ErrDenied) {
		t.Fatal("unlisted peer", e)
	}
	cmd := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", testExecutable(t), "-test.run=^TestForwardedPeer$", "-test.timeout=60s")
	cmd.Env = append(os.Environ(), "SOURCERETURN_ROUTER="+ns, "SOURCERETURN_PEER="+target.String(), "SOURCERETURN_VISITOR="+visitor.String())
	var log strings.Builder
	cmd.Stdout = &log
	cmd.Stderr = &log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	testLANIdle(ctx, t, d, flow, run, i, visitor, target)
	if !lateSuite() {
		checkClose(t, flow, nil)
	}
	if e = cmd.Wait(); e != nil {
		t.Fatal(e, log.String())
	}
	flow, e = d.DialUDP(ctx, visitor, target)
	if e != nil {
		t.Fatal("rebind", e, run("ss", "-uanp"))
	}
	checkClose(t, flow, nil)
}

func testLANIdle(ctx context.Context, t *testing.T, d *Dialer, flow UDPFlow, run func(string, ...string) string, i int, visitor, target netip.AddrPort) {
	t.Helper()
	end := time.Now().Add(35 * time.Second)
	if e := flow.SetDeadline(end); e != nil {
		t.Fatal(e)
	}
	expectByte(t, flow, 'S')
	c, e := d.DialContext(ctx, visitor.Addr(), target)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.SetDeadline(end); e != nil {
		t.Fatal(e)
	}
	expectByte(t, c, 'T')
	if i == 0 && (d.cfg.Firewall != "" || os.Getenv("SOURCERETURN_SUITE") == lanSuite) {
		testExpansion(ctx, t, d, run)
	}
	if lateSuite() {
		tracked, ok := c.(*sourceConn)
		if !ok {
			t.Fatal("untracked TCP")
		}
		tcp, ok := tracked.Conn.(*net.TCPConn)
		if !ok {
			t.Fatal("missing TCP")
		}
		tcpOption(t, tcp, syscall.TCP_LINGER2, 10)
		exerciseUpdate(ctx, t, d, visitor, target)
	}
	defer checkClose(t, c, nil)
	if _, e = flow.Write([]byte("U")); e != nil {
		t.Fatal(e)
	}
	expectByte(t, flow, 'U')
	// Remove the only connection record to model an arbitrarily long idle.
	run("conntrack", "-D", "-f", []string{"ipv4", "ipv6"}[i], "-p", "udp", "--orig-src", target.Addr().String(), "--sport", "9000")
	reloadLive(ctx, t, d, run, i)
	if _, e = c.Write([]byte("I")); e != nil {
		t.Fatal(e)
	}
	expectByte(t, flow, 'I')
	if _, e = flow.Write([]byte("R")); e != nil {
		t.Fatal(e)
	}
	expectByte(t, flow, 'R')
	if lateSuite() {
		checkClose(t, flow, nil)
	}
}

func expectByte(t *testing.T, c net.Conn, want byte) {
	t.Helper()
	var b [1]byte
	if _, e := io.ReadFull(c, b[:]); e != nil || b[0] != want {
		t.Fatalf("want %q, received %q: %v", want, b, e)
	}
}

func TestForwardedPeer(t *testing.T) {
	router := os.Getenv("SOURCERETURN_ROUTER")
	if router == "" {
		t.Skip("requires the namespace peer environment")
	}
	ns, e := os.Readlink("/proc/self/ns/net")
	if e != nil || ns == router || ns == os.Getenv("SOURCERETURN_PARENT_NS") {
		t.Fatal("peer namespace", e)
	}
	target := netip.MustParseAddrPort(os.Getenv("SOURCERETURN_PEER"))
	visitor := netip.MustParseAddrPort(os.Getenv("SOURCERETURN_VISITOR"))
	end := time.Now().Add(45 * time.Second)
	tcp, e := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(target))
	if e != nil {
		t.Fatal(e)
	}
	defer checkClose(t, tcp, nil)
	if e = tcp.SetDeadline(end); e != nil {
		t.Fatal(e)
	}
	udp, e := net.ListenUDP("udp", net.UDPAddrFromAddrPort(target))
	if e != nil {
		t.Fatal(e)
	}
	defer checkClose(t, udp, nil)
	if e = udp.SetDeadline(end); e != nil {
		t.Fatal(e)
	}
	if _, e = udp.WriteToUDPAddrPort([]byte("S"), visitor); e != nil {
		t.Fatal(e)
	}
	c, e := tcp.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	defer checkClose(t, c, nil)
	if peerIP(t, c) != visitor.Addr() {
		t.Fatal("unexpected TCP source", c.RemoteAddr())
	}
	if _, e = fmt.Fprint(c, "T"); e != nil {
		t.Fatal(e)
	}
	if e = c.SetDeadline(end); e != nil {
		t.Fatal(e)
	}
	echoLAN(t, c, udp, visitor)
	if lateSuite() {
		lateReply(t, c, udp, visitor)
	}
}

func lateSuite() bool {
	suite := os.Getenv("SOURCERETURN_SUITE")
	return suite == reviewSuite || strings.HasPrefix(suite, "xt-")
}

func lateReply(t *testing.T, c *net.TCPConn, udp *net.UDPConn, visitor netip.AddrPort) {
	t.Helper()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	tcpOption(t, c, syscall.TCP_QUICKACK, 1)
	if visitor.Addr().Is6() {
		if _, err := c.Write([]byte("D")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := udp.WriteToUDPAddrPort([]byte("L"), visitor); err != nil {
		t.Fatal(err)
	}
}

func tcpOption(t *testing.T, c *net.TCPConn, option, value int) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err = raw.Control(func(fd uintptr) {
		if e := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, option, value); e != nil {
			t.Error(e)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func rewriteMarks(run func(string, ...string) string) {
	run("nft", "add", "table", "inet", "overwrite")
	for _, name := range []string{"prerouting", "output"} {
		kind := "filter"
		if name == "output" {
			kind = "route"
		}
		run("nft", "add", "chain", "inet", "overwrite", name, "{ type "+kind+" hook "+name+" priority -151; }")
		run("nft", "add", "rule", "inet", "overwrite", name, "meta", "l4proto", "{ tcp, udp }", "meta", "mark", "set", "0x4a5")
	}
	for _, af := range []string{"-4", "-6"} {
		run("ip", af, "route", "add", "local", "default", "dev", "lo", "table", "2639")
		run("ip", af, "rule", "add", "priority", "1637", "fwmark", "0x4a5", "lookup", "2639")
	}
}

func echoLAN(t *testing.T, c net.Conn, udp *net.UDPConn, visitor netip.AddrPort) {
	t.Helper()
	if lateSuite() {
		var b [1]byte
		_, addr, err := udp.ReadFromUDPAddrPort(b[:])
		if err != nil || b[0] != 'P' {
			t.Fatal(err, b)
		}
		if _, err = udp.WriteToUDPAddrPort(b[:], addr); err != nil {
			t.Fatal(err)
		}
	}
	t.Helper()
	for i := range 2 {
		if i == 1 {
			expectByte(t, c, 'I')
			if _, e := udp.WriteToUDPAddrPort([]byte("I"), visitor); e != nil {
				t.Fatal(e)
			}
		}
		var b [1]byte
		n, src, e := udp.ReadFromUDPAddrPort(b[:])
		if e != nil || src != visitor || n != 1 {
			t.Fatal("unexpected UDP source", src, e)
		}
		if _, e = udp.WriteToUDPAddrPort(b[:], src); e != nil {
			t.Fatal(e)
		}
	}
}

func setupLAN(ctx context.Context, t *testing.T, run func(string, ...string) string) string {
	t.Helper()
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "lan0", "type", "veth", "peer", "name", "client")
	run("ip", "link", "set", "lan0", "up")
	run("ip", "addr", "add", "198.51.100.1/24", "dev", "lan0")
	run("ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "lan0", "nodad")
	run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=1", "net.ipv4.conf.all.src_valid_mark=1")
	pid := startPeer(ctx, t, run, "198.51.100.2/24", "2001:db8:1::2/64")
	for _, gw := range []string{"198.51.100.1", "2001:db8:1::1"} {
		run("nsenter", "-t", pid, "-n", "--", "ip", "route", "add", "default", "via", gw)
	}
	run("nft", "add", "table", "inet", "foreign")
	run("nft", "add", "chain", "inet", "foreign", "nat", "{ type nat hook postrouting priority srcnat; }")
	run("nft", "add", "rule", "inet", "foreign", "nat", "oifname", "lan0", "masquerade")
	run("nft", "add", "chain", "inet", "foreign", "pre", "{ type filter hook prerouting priority mangle; }")
	run("nft", "add", "rule", "inet", "foreign", "pre", "meta", "mark", "set", "meta", "mark", "|", "1")
	run("ip", "rule", "add", "priority", "1", "fwmark", "2/2", "lookup", "1")
	run("nft", "add", "chain", "inet", "foreign", "in", "{ type nat hook prerouting priority dstnat; }")
	run("nft", "add", "rule", "inet", "foreign", "in", "tcp", "dport", "8000", "dnat", "ip", "to", "198.51.100.2:9000")
	run("nft", "add", "rule", "inet", "foreign", "in", "udp", "dport", "8000", "dnat", "ip6", "to", "[2001:db8:1::2]:9000")
	run("nft", "add", "rule", "inet", "foreign", "pre", "meta", "mark", "set", "(meta mark & 0xff00ffff) | 0x10000")
	run("nft", "add", "table", "inet", "redirect_fixture")
	run("nft", "add", "chain", "inet", "redirect_fixture", "in", "{ type nat hook prerouting priority dstnat; }")
	run("nft", "add", "rule", "inet", "redirect_fixture", "in", "iifname", "lan0", "meta", "l4proto", "{ tcp, udp }", "redirect", "to", ":7778")
	run("nft", "add", "chain", "inet", "redirect_fixture", "out", "{ type nat hook output priority -105; }")
	run("nft", "add", "rule", "inet", "redirect_fixture", "out", "oifname", "lan0", "meta", "l4proto", "{ tcp, udp }", "redirect", "to", ":7778")
	return pid
}

func crashForwarded(t *testing.T, dir string) {
	t.Helper()
	cfg := lanConfig(dir)
	d, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i, src := range []string{clientIPv4, clientIPv6} {
		if _, err = d.DialUDP(t.Context(), netip.AddrPortFrom(netip.MustParseAddr(src), 42000), cfg.Forwarded[0].UDP[i]); err != nil {
			t.Fatal(err)
		}
	}
}

func testMixedPlan(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.lo.rp_filter=0", "net.ipv4.conf.all.src_valid_mark=0")
	run("ip", "route", "add", "192.0.2.0/24", "via", "198.51.100.2")
	run("ip", "-6", "route", "add", "2001:db8::/64", "via", "2001:db8:1::2")
	cfg.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:6000"), netip.MustParseAddrPort("[2001:db8:1::1]:6000")}
	// Dedicated endpoints still reject unqualified redirects. End the
	// redirect scenario before exercising a shared local and LAN plan.
	if _, e := Preview(ctx, cfg); !errors.Is(e, ErrTargetConflict) {
		t.Fatal(e)
	}
	run("nft", "delete", "table", "inet", "redirect_fixture")
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SetTargets(ctx, Targets{DedicatedUDP: cfg.Forwarded[0].UDP, Forwarded: cfg.Forwarded}); !errors.Is(err, ErrInvalid) {
		t.Fatal("overlapping update", err)
	}
	for i, src := range []string{clientIPv4, clientIPv6} {
		v := netip.AddrPortFrom(netip.MustParseAddr(src), 42000)
		l, e := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(cfg.DedicatedTCP[i]))
		if e != nil {
			t.Fatal(e)
		}
		local, e := d.DialContext(ctx, v.Addr(), cfg.DedicatedTCP[i])
		if e != nil {
			t.Fatal(e)
		}
		checkClose(t, local, nil)
		checkClose(t, l, nil)
		f, e := d.DialUDP(ctx, v, cfg.Forwarded[0].UDP[i])
		if e != nil {
			t.Fatal(e)
		}
		checkClose(t, f, nil)
	}
	checkClose(t, d, nil)
}

func TestForwardedConflicts(t *testing.T) {
	for line, want := range map[string]uint32{
		"meta mark set meta mark & 0xff01ffff | 0x00010000": 0x00ff0000,
		"meta mark set meta mark & 0xffffff01 | 1":          0xff,
		"ct mark set ct mark & 0xffffd6ff ^ 0x0100":         0x2900,
		"ct mark set meta mark & 0x100 | 0x200":             ^uint32(0),
	} {
		if got := netown.NFTMarkMask(line); got != want {
			t.Fatalf("%s: got %#x want %#x", line, got, want)
		}
	}
	for line, want := range map[string]bool{
		"type nat hook postrouting priority -199; policy accept;":   true,
		"type nat hook prerouting priority -199; policy accept;":    true,
		"type nat hook output priority -105; policy accept;":        false,
		"type filter hook prerouting priority -300; policy accept;": false,
	} {
		c := lanConfig("")
		u := newInventory(Reservations{})
		u.firewall(c, line, "table test chain translation", false)
		if err := u.targetConflict(c); errors.Is(err, ErrTargetConflict) != want {
			t.Fatal(line, err)
		}
	}
}

func testRouteConflict(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	run("ip", "link", "add", "tunnel0", "type", "dummy")
	run("ip", "link", "set", "tunnel0", "up")
	for _, af := range []string{"-4", "-6"} {
		run("ip", af, "route", "add", "default", "dev", "tunnel0", "table", "77")
		run("ip", af, "rule", "add", "pref", "800", "lookup", "77")
	}
	report, err := Preview(ctx, cfg)
	if !errors.Is(err, ErrNoRoute) || len(report.Families) != 2 {
		t.Fatal(err)
	}
	for _, f := range report.Families {
		for _, target := range f.Targets {
			if !errors.Is(target.Err, ErrNoRoute) || !strings.Contains(target.Err.Error(), "table 77 dev tunnel0") {
				t.Fatal(target)
			}
		}
	}
	for _, af := range []string{"-4", "-6"} {
		run("ip", af, "rule", "del", "pref", "800", "lookup", "77")
	}
	run("ip", "link", "del", "tunnel0")
}

// Redirect every datagram at an independent transparent listener after
// the early guard. Delivery must still reach the original UDP socket.
func interceptUDP(ctx context.Context, t *testing.T, run func(string, ...string) string) {
	t.Helper()
	for _, v6 := range []bool{false, true} {
		family, network := "ip", "udp4"
		if v6 {
			family, network = "ip6", "udp6"
		}
		lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
			var err error
			e := raw.Control(func(fd uintptr) { err = configureSocket(int(fd), v6, 0, "") })
			return errors.Join(err, e)
		}}
		pc, err := lc.ListenPacket(ctx, network, ":18432")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { checkClose(t, pc, nil) })
		run("nft", "add", "rule", "inet", "overwrite", "prerouting", "meta", "l4proto", "udp", "tproxy", family, "to", ":18432")
	}
}
func reloadLive(ctx context.Context, t *testing.T, d *Dialer, run func(string, ...string) string, i int) {
	t.Helper()
	if d.cfg.Firewall != "" {
		tool := xtTool(d.cfg.Firewall, i == 1)
		run(tool, "-t", "mangle", "-F")
		run(tool, "-t", "mangle", "-I", "PREROUTING", "1", "-j", "MARK", "--set-mark", "0x123")
	} else {
		run("nft", "delete", "table", "inet", (&ipSourceObjects{cfg: d.cfg}).name())
	}
	if restored, checkErr := d.observe(ctx, true); checkErr != nil {
		t.Fatal("reload", restored, checkErr)
	}
}
