//go:build linux && !android

package sourcereturn

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	mappedSuite = "translation"
	mappedEnv   = "SOURCERETURN_MAPPING"
	mappedPort  = 45001
)

// The real visitor and the transparent socket deliberately share a
// tuple. A reply belonging to the gateway's DNAT must reach the visitor.
func testTranslation(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	device := setupLAN(ctx, t, run)
	run("nft", "delete", "table", "inet", "redirect_fixture")
	run("nft", "flush", "chain", "inet", "foreign", "nat")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	run("ip", "link", "add", "outside", "type", "veth", "peer", "name", "client")
	run("ip", "link", "set", "outside", "up")
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "outside")
	run("ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "outside", "nodad")
	visitor := startPeer(ctx, t, run, "192.0.2.2/24", "2001:db8::2/64")
	run("nft", "add", "rule", "inet", "foreign", "in", "udp", "dport", "8000", "dnat", "ip", "to", "198.51.100.2:9000")
	cfg := lanConfig(t.TempDir())
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	for i, target := range cfg.Forwarded[0].UDP {
		src := netip.MustParseAddr([]string{clientIPv4, clientIPv6}[i])
		f, e := d.DialUDP(ctx, netip.AddrPortFrom(src, mappedPort), target)
		if e != nil {
			t.Fatal(e)
		}
		mappedExchange(ctx, t, device, visitor, target, routerAddresses()[i])
		checkClose(t, f, nil)
	}
}

func mappedExchange(ctx context.Context, t *testing.T, device, visitor string, target netip.AddrPort, router string) {
	t.Helper()
	helper := func(pid, mode string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", testExecutable(t), "-test.run=^TestMappingPeer$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), mappedEnv+"="+mode)
		return cmd
	}
	server := helper(device, target.String())
	pipe, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err = io.ReadFull(pipe, b[:]); err != nil || b[0] != 'R' {
		t.Fatal(err, b)
	}
	client := helper(visitor, netip.AddrPortFrom(netip.MustParseAddr(router), 8000).String())
	if out, e := client.CombinedOutput(); e != nil {
		t.Error(string(out), e)
	}
	if err = server.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestMappingPeer(t *testing.T) {
	raw := os.Getenv(mappedEnv)
	if raw == "" {
		return
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || os.Getenv("SOURCERETURN_PARENT_NS") == "" || ns == os.Getenv("SOURCERETURN_PARENT_NS") {
		t.Fatal(ns, err)
	}
	ap := netip.MustParseAddrPort(raw)
	local := ap
	if ap.Port() == 8000 {
		local = netip.AddrPortFrom(netip.MustParseAddr(clientIPv4), mappedPort)
		if ap.Addr().Is6() {
			local = netip.AddrPortFrom(netip.MustParseAddr(clientIPv6), mappedPort)
		}
	}
	c, err := net.ListenUDP(udpProtocol, net.UDPAddrFromAddrPort(local))
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, c, nil)
	if err = c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if ap != local {
		if _, err = c.WriteToUDPAddrPort([]byte("A"), ap); err != nil {
			t.Fatal(err)
		}
	} else if _, err = os.Stdout.WriteString("R"); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	n, from, err := c.ReadFromUDPAddrPort(b[:])
	if err != nil || n != 1 || b[0] != 'A' {
		t.Fatal(err, from)
	}
	if ap == local {
		if _, err = c.WriteToUDPAddrPort(b[:], from); err != nil {
			t.Fatal(err)
		}
	} else if from != ap {
		t.Fatal(from)
	}
}
