//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/gob"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

//go:embed testdata/*.gob.txt
var journalFixtures embed.FS

const activeFixture = "active"
const pendingFixture = "pending"

// Produced by the five-object release, before LAN support.
func TestFiveObjectJournal(t *testing.T) {
	for _, name := range []string{"clean", activeFixture, pendingFixture, guardSuite} {
		t.Run(name, func(t *testing.T) {
			b, err := journalFixtures.ReadFile("testdata/" + name + ".gob.txt")
			if err != nil {
				t.Fatal(err)
			}
			b, err = base64.StdEncoding.DecodeString(string(b))
			if err != nil {
				t.Fatal(err)
			}
			h := linuxSourceHost{dir: "/example"}
			var j sourceJournal
			if err = gob.NewDecoder(bytes.NewReader(b)).Decode(&j); err != nil {
				t.Fatal(err)
			}
			if err = h.loadJournal(j); err != nil {
				t.Fatal(err)
			}
			if (h.state.Owned[returnNFT] != "") != (name == activeFixture) || h.state.Active != (name == activeFixture) || (h.state.Pending == returnNFT+1) != (name == pendingFixture) || (h.state.Guard.Token != "") != (name != "clean") {
				t.Fatal(h.state)
			}
		})
	}
}

func testLANReview(t *testing.T, ns string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	pid := setupLAN(ctx, t, run)
	enableWAN(run)
	cfg := lanConfig(t.TempDir())
	sources := []netip.Addr{netip.MustParseAddr(clientIPv4), netip.MustParseAddr(clientIPv6)}
	reserveSecondLAN(run, &cfg)
	for i, src := range sources {
		t.Run("late"+src.String(), func(t *testing.T) {
			d := openTest(ctx, t, cfg)
			testForwardedFamily(ctx, t, d, run, ns, pid, i, src)
			out := run("nft", "list", "chain", "inet", "foreign", "leak")
			if state := run("nsenter", "-t", pid, "-n", "--", "ss", "-tan", "state", "last-ack"); strings.Contains(state, ":9000") {
				t.Error(state)
			}
			if strings.Count(out, "counter packets 0 ") != 2 {
				t.Error(out)
			}
		})
		t.Run("errors"+src.String(), func(t *testing.T) {
			d := openTest(ctx, t, cfg)
			testLANError(ctx, t, d, src, cfg.Forwarded[0].UDP[i])
		})
	}
	t.Run("mixed", func(t *testing.T) {
		c := cfg
		c.DedicatedTCP = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:6000")}
		d := openTest(ctx, t, c)
		testForwardedFamily(ctx, t, d, run, ns, pid, 0, sources[0])
	})
	t.Run("down", func(t *testing.T) {
		d := openTest(ctx, t, cfg)
		run("ip", "link", "set", "lan0", "down")
		if _, err := d.observe(ctx, true); err != nil {
			t.Error(err)
		}
		run("ip", "link", "set", "lan0", "up")
		run("ip", "-6", "addr", "replace", "2001:db8:1::1/64", "dev", "lan0", "nodad")
	})
	t.Run("partial", func(t *testing.T) { testPartialLAN(ctx, t, openTest(ctx, t, cfg), run) })
	t.Run("remove", func(t *testing.T) {
		d := openTest(ctx, t, cfg)
		run("ip", "link", "del", "lan0")
		checkClose(t, d, nil)
		run("ip", "link", "add", "lan0", "type", "dummy")
		if e := Recover(ctx, cfg.StateDir); e != nil {
			t.Error(e)
		}
		checkClose(t, d, nil)
	})
}

func enableWAN(run func(string, ...string) string) {
	run("nft", "delete", "table", "inet", "redirect_fixture")
	run("ip", "link", "add", "wan0", "type", "dummy")
	run("ip", "link", "set", "wan0", "up")
	run("ip", "route", "add", "192.0.2.0/24", "dev", "wan0")
	run("ip", "-6", "route", "add", "2001:db8::/64", "dev", "wan0")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.lo.rp_filter=0", "net.ipv4.conf.all.src_valid_mark=1")
	run("nft", "add", "chain", "inet", "foreign", "leak", "{ type filter hook forward priority 0; }")
	for _, proto := range []string{tcpProtocol, udpProtocol} {
		run("nft", "add", "rule", "inet", "foreign", "leak", "oifname", "wan0", proto, "sport", "9000", "counter")
	}
}

func testLANError(ctx context.Context, t *testing.T, d *Dialer, src netip.Addr, target netip.AddrPort) {
	t.Helper()
	f, e := d.DialUDP(ctx, netip.AddrPortFrom(src, 43000), target)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write([]byte("x")); e != nil {
		t.Fatal(e)
	}
	if _, e = f.Read(make([]byte, 1)); !errors.Is(e, syscall.ECONNREFUSED) {
		t.Error("missing ICMP", e)
	}
}

func exerciseUpdate(ctx context.Context, t *testing.T, d *Dialer, visitor, target netip.AddrPort) {
	t.Helper()
	if len(d.cfg.Forwarded) > 1 {
		ap := d.cfg.Forwarded[1].UDP[0]
		other := netip.AddrPortFrom(netip.MustParseAddr(clientIPv4), 45000)
		removed, err := d.DialUDP(ctx, other, ap)
		if err != nil {
			t.Fatal(err)
		}
		next := d.cfg.targets()
		next.Forwarded = next.Forwarded[:1]
		if err = d.SetTargets(ctx, next); err != nil {
			t.Fatal(err)
		}
		if _, err = removed.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		if _, err = d.DialUDP(ctx, other, ap); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
	}
	probe := Probe{Protocol: udpProtocol, Visitor: netip.AddrPortFrom(visitor.Addr(), 44000), Target: target,
		Exchange: func(context.Context, net.Conn) error { return ErrNoReply }}
	testProbeCallback(ctx, t, d, probe)
	if err := d.CheckReturn(ctx, probe); !errors.Is(err, ErrNoReply) {
		t.Fatal(err)
	}
	if _, err := d.DialUDP(ctx, probe.Visitor, target); !errors.Is(err, ErrNoReply) {
		t.Fatal(err)
	}
	probe.Exchange = func(_ context.Context, c net.Conn) error {
		if _, err := c.Write([]byte("P")); err != nil {
			return err
		}
		expectByte(t, c, 'P')
		return nil
	}
	if err := d.CheckReturn(ctx, probe); err != nil {
		t.Fatal(err)
	}
}

func reserveSecondLAN(run func(string, ...string) string, cfg *Config) {
	run("ip", "link", "add", "lan1", "type", "dummy")
	run("ip", "link", "set", "lan1", "up")
	run("ip", "addr", "add", "198.18.1.1/24", "dev", "lan1")
	cfg.Forwarded = append(cfg.Forwarded, Forwarded{Interface: "lan1", UDP: []netip.AddrPort{netip.MustParseAddrPort("198.18.1.2:9000")}})
}
func openTest(ctx context.Context, t *testing.T, c Config) *Dialer {
	t.Helper()
	d, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkClose(t, d, nil) })
	return d
}
