//go:build linux && !android

package sourcereturn

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/djylb/sourcereturn/netown"
)

// testForget removes one connection and keeps its neighbour.
func testForget(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	run("ip", "link", "set", "lo", "up")
	run("nft", "add", "table", "inet", "track")
	run("nft", "add", "chain", "inet", "track", "out", "{ type filter hook output priority 0; }")
	run("nft", "add", "rule", "inet", "track", "out", "ct", "state", "new", "accept")
	for _, local := range []string{"127.0.0.1:0", "[::1]:0"} {
		v6 := netip.MustParseAddrPort(local).Addr().Is6()
		var lc net.ListenConfig
		sink, err := lc.ListenPacket(ctx, "udp", local)
		if err != nil {
			t.Fatal(err)
		}
		defer checkClose(t, sink, nil)
		var sources [2]netip.AddrPort
		var dialer net.Dialer
		for i := range sources {
			conn, e := dialer.DialContext(ctx, "udp", sink.LocalAddr().String())
			if e != nil {
				t.Fatal(e)
			}
			defer checkClose(t, conn, nil)
			sources[i] = netip.MustParseAddrPort(conn.LocalAddr().String())
			sendOne(t, conn)
		}
		first := flowsFrom(ctx, t, v6, sources[0])
		if len(first) != 1 || first[0].Protocol != unix.IPPROTO_UDP || first[0].Target.String() != sink.LocalAddr().String() {
			t.Fatal(first)
		}
		if err = first[0].Delete(ctx); err != nil {
			t.Fatal(err)
		}
		if len(flowsFrom(ctx, t, v6, sources[0])) != 0 || len(flowsFrom(ctx, t, v6, sources[1])) != 1 {
			t.Fatal("wrong connection removed")
		}
		if err = first[0].Delete(ctx); err != nil {
			t.Fatal("already forgotten", err)
		}
	}
}

func sendOne(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
}

func flowsFrom(ctx context.Context, t *testing.T, v6 bool, source netip.AddrPort) []netown.Flow {
	t.Helper()
	var found []netown.Flow
	if err := netown.VisitFlows(ctx, v6, 0, func(f netown.Flow) error {
		if f.Source == source {
			found = append(found, f)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return found
}
