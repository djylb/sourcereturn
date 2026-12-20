//go:build linux && !android

package sourcereturn

import (
	"net/netip"
	"os"
	"testing"
)

func BenchmarkReplyRoutes(b *testing.B) {
	if os.Getenv("SOURCERETURN_BENCH") != "1" {
		b.Skip("requires isolated policy routes")
	}
	c := systemConfig("")
	source, target := netip.MustParseAddr("192.0.2.2"), c.DedicatedTCP[0]
	for b.Loop() {
		if err := checkRoutes(b.Context(), source, target, tcpProtocol, c.resources()); err != nil {
			b.Fatal(err)
		}
	}
}
