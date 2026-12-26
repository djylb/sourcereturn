//go:build linux && !android

package sourcereturn

import (
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/djylb/sourcereturn/netown"
)

func TestChoiceAndProof(t *testing.T) {
	u := newInventory(Reservations{Tables: []uint32{1}, Priorities: []uint32{1}, MarkMask: 1})
	u.Tables[2] = "named table"
	var rule netown.RoutingRecord
	if err := json.Unmarshal([]byte(`{"priority":2,"fwmark":"2","fwmask":"2","table":3}`), &rule); err != nil {
		t.Fatal(err)
	}
	if err := u.rule(rule, "-6", 2, 3, true); err != nil {
		t.Fatal(err)
	}
	u.firewall(Config{}, netown.RuleLine{Text: "ct mark set ct mark | 4"})
	u.firewall(Config{}, netown.RuleLine{Text: "-j CONNMARK --restore-mark --ctmask 8 --nfmask 16", Saved: true})
	u.UseMask(32, "conntrack")
	want := Resources{Table: 29100, Priority: 3, MarkBit: 1 << 29}
	got, err := u.choose(Config{}, Resources{})
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	last := Resources{Table: math.MaxUint32, Priority: netown.MainPriority - 1, MarkBit: 1 << 31}
	if got, err = u.choose(Config{}, last); err != nil || got != last {
		t.Fatal(got, err)
	}
	if err = u.rule(nil, "-4", 3, 254, true); err != nil {
		t.Fatal(err)
	}
	if _, err = u.choose(Config{}, last); !errors.Is(err, ErrPriorityInUse) {
		t.Fatal(err)
	}
	for _, line := range []string{"meta mark set ct mark", "ct mark set 0", "ct zone set 3", "meta mark vmap @values", "xt match foo"} {
		u = newInventory(Reservations{})
		u.firewall(Config{}, netown.RuleLine{Text: line, Handle: 7})
		_, err = u.choose(Config{}, last)
		var detail *CheckError
		if !errors.Is(err, ErrMarkInUse) || !errors.Is(err, ErrConflict) || !errors.As(err, &detail) || !strings.Contains(detail.Object, "handle 7") {
			t.Fatal(line, err)
		}
	}
}

func TestDiagnosticReasons(t *testing.T) {
	for _, cause := range []error{fs.ErrPermission, &exec.ExitError{Stderr: []byte("Operation not permitted")}} {
		if err := netown.Diagnostic("probe", cause); !errors.Is(err, cause) || !errors.Is(err, ErrPermissionDenied) {
			t.Fatal(err)
		}
	}
	if err := netown.Diagnostic("probe", fs.ErrClosed); !errors.Is(err, fs.ErrClosed) || !errors.Is(err, ErrCheckFailed) {
		t.Fatal(err)
	}
	c := systemConfig(filepath.Join(t.TempDir(), "absent"))
	t.Setenv("PATH", t.TempDir())
	c.InterfaceAddrs = func() ([]netip.Addr, error) { return nil, nil }
	r, err := Preview(t.Context(), c)
	var detail *CheckError
	if !errors.Is(err, ErrToolMissing) || !errors.As(err, &detail) || detail.Object != nftTool || !errors.Is(r.Shared, ErrToolMissing) {
		t.Fatal(r, err)
	}
	if _, err = os.Stat(c.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestFirewallConflictIsPerTarget(t *testing.T) {
	c := systemConfig("")
	u := newInventory(c.Reserved)
	u.firewall(c, netown.RuleLine{Text: "dnat ip to 192.0.2.1:8080"})
	if !errors.Is(u.blocked[endpoint{tcpProtocol, c.DedicatedTCP[0]}], ErrTargetConflict) || u.blocked[endpoint{tcpProtocol, c.DedicatedTCP[1]}] != nil {
		t.Fatal(u.blocked)
	}
}

func TestUDPPortIsolation(t *testing.T) {
	c := systemConfig("")
	c.DedicatedUDP = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9000")}
	u := newInventory(c.Reserved)
	u.firewall(c, netown.RuleLine{Text: "udp dport 53 dnat ip to 192.0.2.3:9000"})
	if !errors.Is(u.blocked[endpoint{udpProtocol, c.DedicatedUDP[0]}], ErrTargetConflict) {
		t.Fatal("DNAT to same dedicated UDP port on another address")
	}
}
