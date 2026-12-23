//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/sourcereturn/netown"
)

const (
	alternateV6  = "2001:db8::3"
	wildcardPort = 9000
	fixedPort    = 9001
	closedPort   = 9002
	visitorPort  = 14000
)

func udpFixture(t *testing.T, run func(string, ...string) string) Config {
	t.Helper()
	c := systemConfig(t.TempDir())
	c.Table, c.Priority, c.MarkBit = 0, 0, 0
	c.AllowSource = func(netip.Addr) bool { return true }
	run("ip", "addr", "add", "192.0.2.3/24", "dev", "outside")
	run("ip", "-6", "addr", "add", alternateV6+"/64", "dev", "outside", "nodad")
	for i, addr := range []string{"192.0.2.3", alternateV6} {
		backend := netip.MustParseAddr(addr)
		// Force a source different from the endpoint used for injection.
		run("ip", netown.FamilyArg(i == 1), "route", "add", []string{clientIPv4, clientIPv6}[i], "dev", "outside", "src", c.DedicatedTCP[i].Addr().String())
		for _, port := range []uint16{wildcardPort, fixedPort, closedPort} {
			c.DedicatedUDP = append(c.DedicatedUDP, netip.AddrPortFrom(backend, port))
		}
	}
	for _, ap := range c.DedicatedTCP {
		c.DedicatedUDP = append(c.DedicatedUDP, netip.AddrPortFrom(ap.Addr(), 9003))
	}
	return c
}

func testUDP(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	testUDPPreview(ctx, t, c, run)
	run("ip", "link", "set", "lo", "mtu", "1280")
	testUDPFlows(ctx, t, c, run)
	assertFragmentation(t, run)
	run("ip", "link", "set", "lo", "mtu", "65536")
	c.DedicatedTCP = nil
	testUDPScale(ctx, t, c, run)
	if os.Getenv("SOURCERETURN_BENCH") == "1" {
		measureUDP(ctx, t, c)
	}
	if err := RemoveUDPGuard(ctx, c.StateDir); err != nil {
		t.Fatal(err)
	}
}

func testUDPFlows(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err, run("nft", "-a", "-s", "-n", "list", "ruleset"))
	}
	defer checkClose(t, d, nil)
	pending := make([]UDPFlow, 0, 2)
	backends := make([]*net.UDPConn, 0, 2)
	for i, ip := range []string{clientIPv4, clientIPv6} {
		visitor := netip.AddrPortFrom(netip.MustParseAddr(ip), visitorPort)
		group := c.DedicatedUDP[i*3 : i*3+3]
		bindAddr := netip.IPv4Unspecified()
		if i == 1 {
			bindAddr = netip.IPv6Unspecified()
		}
		wildcard := listenUDP(ctx, t, netip.AddrPortFrom(bindAddr, wildcardPort))
		fixed := listenUDP(ctx, t, group[1])
		f := newFlow(ctx, t, d, visitor, group[:2]...)
		for _, busy := range []netip.AddrPort{visitor, netip.AddrPortFrom(visitor.Addr(), wildcardPort)} {
			if _, err = d.DialUDP(ctx, busy, group[0]); !errors.Is(err, ErrPortInUse) || !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatal("occupied visitor", err)
			}
		}
		checkUDPReply(t, wildcard, visitor, f, []byte("first"), true)
		checkUDPRequest(t, f, group[0], wildcard, visitor, []byte("request"))
		checkUDPRequest(t, f, group[1], fixed, visitor, []byte("fixed"))
		run("conntrack", "-D", "-f", []string{ipv4Name, ipv6Name}[i], "-p", "udp", "--orig-src", ip, "--sport", strconv.Itoa(visitorPort))
		checkUDPReply(t, wildcard, visitor, f, []byte("expired"), true)
		testUDPSizes(t, f, fixed, visitor, group[1])
		checkClose(t, f, nil)
		testICMP(ctx, t, d, visitor, group[2])
		pending = append(pending, newFlow(ctx, t, d, visitor, group[0]))
		backends = append(backends, wildcard)
	}
	testDualSocket(ctx, t, d, c.DedicatedUDP[6:])
	testLateUDP(t, d, pending, backends, run)
}

func listenUDP(ctx context.Context, t *testing.T, ap netip.AddrPort) *net.UDPConn {
	t.Helper()
	network := "udp4"
	if ap.Addr().Is6() {
		network = "udp6"
	}
	s, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(ap))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	deadline, _ := ctx.Deadline()
	if err = s.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return s
}

func newFlow(ctx context.Context, t *testing.T, d *Dialer, visitor netip.AddrPort, targets ...netip.AddrPort) UDPFlow {
	t.Helper()
	f, err := d.DialUDP(ctx, visitor, targets...)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err = f.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return f
}

func checkUDPReply(t *testing.T, s *net.UDPConn, v netip.AddrPort, f UDPFlow, b []byte, wild bool) {
	t.Helper()
	if _, err := s.WriteToUDPAddrPort(b, v); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(b)+1)
	n, from, err := f.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], b) || wild && from.String() == f.RemoteAddr().String() {
		t.Fatal("reply", v, from, n, err)
	}
}

func checkUDPRequest(t *testing.T, f UDPFlow, target netip.AddrPort, s *net.UDPConn, v netip.AddrPort, b []byte) {
	t.Helper()
	if _, err := f.WriteTo(b, net.UDPAddrFromAddrPort(target)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(b)+1)
	n, peer, err := s.ReadFromUDPAddrPort(buf)
	if err != nil || netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()) != v || !bytes.Equal(buf[:n], b) {
		t.Fatal("visitor", peer, n, err)
	}
}

func testUDPSizes(t *testing.T, f UDPFlow, s *net.UDPConn, v, ap netip.AddrPort) {
	t.Helper()
	for _, size := range []int{0, 60000} {
		b := bytes.Repeat([]byte{47}, size)
		checkUDPRequest(t, f, ap, s, v, b)
		checkUDPReply(t, s, v, f, b, false)
	}
	if _, err := s.WriteToUDPAddrPort([]byte("large"), v); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read(make([]byte, 2)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, 65536)); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatal(err)
	}
}

func testICMP(ctx context.Context, t *testing.T, d *Dialer, v, ap netip.AddrPort) {
	t.Helper()
	f := newFlow(ctx, t, d, v, ap)
	defer checkClose(t, f, nil)
	if _, err := f.Write([]byte("no listener")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal("ICMP", err)
	}
}

func testLateUDP(t *testing.T, d *Dialer, flows []UDPFlow, servers []*net.UDPConn, run func(string, ...string) string) {
	t.Helper()
	run("nft", "add", "table", "inet", "late")
	for _, p := range []string{"-10", "10"} {
		name := "before"
		if p == "10" {
			name = "after"
		}
		run("nft", "add", "chain", "inet", "late", name, "{ type filter hook postrouting priority "+p+"; }")
		run("nft", "add", "rule", "inet", "late", name, "oifname", "outside", "udp", "sport", "9000", "counter")
	}
	checkClose(t, d, nil)
	for i, f := range flows {
		if _, err := f.Write([]byte("revoked")); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		if _, err := servers[i].WriteTo([]byte("late"), f.LocalAddr()); err != nil && !errors.Is(err, syscall.EPERM) {
			t.Fatal(err)
		}
	}
	out := run("nft", "list", "table", "inet", "late")
	if !strings.Contains(out, "counter packets 2 ") || !strings.Contains(out, "counter packets 0 ") {
		t.Fatal(out)
	}
	run("nft", "delete", "table", "inet", "late")
}

func testUDPScale(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	const flowCount = 2048
	ap := c.DedicatedUDP[6]
	srv := listenUDP(ctx, t, ap)
	defer checkClose(t, srv, nil)
	for i := range flowCount {
		v := netip.AddrPortFrom(netip.MustParseAddr(clientIPv4), uint16(15000+i))
		f := newFlow(ctx, t, d, v, ap)
		payload := strconv.AppendInt(nil, int64(i), 10)
		checkUDPRequest(t, f, ap, srv, v, payload)
		checkUDPReply(t, srv, v, f, payload, false)
	}
	d.mu.Lock()
	count := len(d.live)
	d.mu.Unlock()
	if count != flowCount {
		t.Fatal("missing flows", count)
	}
	run("nft", "add", "table", "inet", "reload")
	run("nft", "add", "chain", "inet", "reload", "foreign")
	run("nft", "add", "rule", "inet", "reload", "foreign", "meta", "mark", "set", "meta", "mark", "|", strconv.FormatUint(uint64(d.Resources().MarkBit), 10))
	select {
	case <-d.Done():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !errors.Is(d.Err(), ErrMarkInUse) || d.CleanupErr() != nil {
		t.Fatal(d.Err())
	}
	run("nft", "delete", "table", "inet", "reload")
	checkClose(t, d, nil)
	if status, e := InspectCleanup(c.StateDir); e != nil || status.Pending || len(d.live) > 0 {
		t.Fatal("incomplete shutdown", status, e)
	}
}

func testDualSocket(ctx context.Context, t *testing.T, d *Dialer, targets []netip.AddrPort) {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{Port: 9003})
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, srv, nil)
	deadline, _ := ctx.Deadline()
	if err = srv.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	for i, src := range []string{"192.0.2.4", "2001:db8::4"} {
		v := netip.AddrPortFrom(netip.MustParseAddr(src), visitorPort)
		f := newFlow(ctx, t, d, v, targets[i])
		checkUDPRequest(t, f, targets[i], srv, v, []byte("shared socket"))
		checkUDPReply(t, srv, v, f, []byte("second visitor"), false)
		if _, err = f.WriteTo(nil, net.UDPAddrFromAddrPort(targets[1-i])); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
		checkClose(t, f, nil)
	}
}

func measureUDP(ctx context.Context, t *testing.T, c Config) {
	t.Helper()
	c.CheckInterval = time.Hour
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	for _, a := range c.DedicatedUDP[6:] {
		plainAP := netip.AddrPortFrom(a.Addr(), 9004)
		servers := [2]*net.UDPConn{listenUDP(ctx, t, plainAP), listenUDP(ctx, t, a)}
		src := netip.MustParseAddr(clientIPv4)
		if a.Addr().Is6() {
			src = netip.MustParseAddr(clientIPv6)
		}
		plain, err := net.DialUDP(udpProtocol, nil, net.UDPAddrFromAddrPort(plainAP))
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		if err = plain.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		transparent := newFlow(ctx, t, d, netip.AddrPortFrom(src, visitorPort), a)
		for i, conn := range []net.Conn{plain, transparent} {
			s := servers[i]
			for _, size := range []int{64, 1200} {
				res := udpRoundTrip(conn, s, size)
				if res.N == 0 {
					t.Fatal("round trip failed")
				}
				t.Log("UDP", src.BitLen(), []string{"plain", "transparent"}[i], size, res.String(), res.MemString())
			}
			checkClose(t, conn, nil)
		}
	}
}

func assertFragmentation(t *testing.T, run func(string, ...string) string) {
	t.Helper()
	out := run("nstat", "-asz", "IpFragCreates", "Ip6FragCreates")
	for _, key := range []string{"IpFragCreates", "Ip6FragCreates"} {
		_, tail, ok := strings.Cut(out, key)
		if !ok || strings.Fields(tail)[0] == "0" {
			t.Fatal(out)
		}
	}
	t.Log(out)
}

func udpRoundTrip(conn net.Conn, s *net.UDPConn, size int) testing.BenchmarkResult {
	return testing.Benchmark(func(b *testing.B) {
		b.Helper()
		b.SetBytes(int64(size * 2))
		payload := make([]byte, size)
		for b.Loop() {
			if _, e := conn.Write(payload); e != nil {
				b.Fatal(e)
			}
			n, peer, e := s.ReadFromUDPAddrPort(payload)
			if e != nil || n != size {
				b.Fatal(n, e)
			}
			if _, e = s.WriteToUDPAddrPort(payload, peer); e != nil {
				b.Fatal(e)
			}
			if n, e = conn.Read(payload); e != nil || n != size {
				b.Fatal(n, e)
			}
		}
	})
}

func testUDPPreview(ctx context.Context, t *testing.T, c Config, run func(string, ...string) string) {
	t.Helper()
	if p, err := Preview(ctx, c); err != nil || p.Resources.UDPGuardTable != guardName || p.Families[0].Targets[0].Err != nil {
		t.Fatal("automatic guard", p, err)
	}
	if p, e := Preview(ctx, c, netip.MustParseAddr(clientIPv4), netip.MustParseAddr(clientIPv6)); e != nil {
		t.Fatal(e, p, run("nft", "-a", "-s", "-n", "list", "ruleset"))
	}

	remote := c
	remote.DedicatedUDP = slices.Clone(c.DedicatedUDP)
	for i, ip := range []string{clientIPv4, clientIPv6} {
		remote.DedicatedUDP[i*3] = netip.AddrPortFrom(netip.MustParseAddr(ip), wildcardPort)
	}
	r, err := Preview(ctx, remote)
	if !errors.Is(err, ErrNotLocal) || r.Shared != nil {
		t.Fatal(err)
	}
	for _, family := range r.Families {
		if !errors.Is(family.Targets[1].Err, ErrNotLocal) || family.Targets[1].Protocol != udpProtocol {
			t.Fatal(family)
		}
	}
	if _, err = Open(ctx, remote); !errors.Is(err, ErrNotLocal) {
		t.Fatal(err)
	}
}
