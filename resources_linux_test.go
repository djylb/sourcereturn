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
)

func TestChoiceAndProof(t *testing.T) {
	u := newInventory(Reservations{Tables: []uint32{1}, Priorities: []uint32{1}, MarkMask: 1})
	u.tables[2] = "named table"
	var rule ipRecord
	if err := json.Unmarshal([]byte(`{"priority":2,"fwmark":"2","fwmask":"2","table":3}`), &rule); err != nil {
		t.Fatal(err)
	}
	if err := u.rule(rule, "-6", 2, 3, true); err != nil {
		t.Fatal(err)
	}
	u.firewall(Config{}, "ct mark set ct mark | 0x4", "nft", false)
	u.firewall(Config{}, "-j CONNMARK --restore-mark --ctmask 8 --nfmask 16", "legacy", true)
	mask, ok := flowMark("tcp 6 mark=32")
	if !ok {
		t.Fatal("missing conntrack mark")
	}
	u.useMask(mask, "conntrack")
	want := Resources{Table: 4, Priority: 3, MarkBit: 64}
	got, err := u.choose(Config{}, Resources{})
	if err != nil || got != want {
		t.Fatal(got, err)
	}
	last := Resources{Table: math.MaxUint32, Priority: mainPriority - 1, MarkBit: 1 << 31}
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
		u.firewall(Config{}, line, "nft chain test handle 7", false)
		_, err = u.choose(Config{}, last)
		var detail *CheckError
		if !errors.Is(err, ErrMarkInUse) || !errors.Is(err, ErrConflict) || !errors.As(err, &detail) || !strings.Contains(detail.Object, "handle 7") {
			t.Fatal(line, err)
		}
	}
}

func TestDiagnosticReasons(t *testing.T) {
	for _, cause := range []error{fs.ErrPermission, &exec.ExitError{Stderr: []byte("Operation not permitted")}} {
		if err := diagnostic("probe", cause); !errors.Is(err, cause) || !errors.Is(err, ErrPermissionDenied) {
			t.Fatal(err)
		}
	}
	for _, line := range []string{"tcp 6", "mark=?", "mark=4294967296"} {
		if _, ok := flowMark(line); ok {
			t.Fatal("ambiguous flow", line)
		}
	}
	c := systemConfig(filepath.Join(t.TempDir(), "absent"))
	t.Setenv("PATH", t.TempDir())
	c.InterfaceAddrs = func() ([]netip.Addr, error) { return nil, nil }
	r, err := Preview(t.Context(), c)
	var detail *CheckError
	if !errors.Is(err, ErrToolMissing) || !errors.As(err, &detail) || detail.Object != "ip" || !errors.Is(r.Shared, ErrToolMissing) {
		t.Fatal(r, err)
	}
	if _, err = os.Stat(c.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestFirewallConflictIsPerTarget(t *testing.T) {
	c := systemConfig("")
	u := newInventory(c.Reserved)
	u.firewall(c, "dnat ip to 192.0.2.1:8080", "rule", false)
	if !errors.Is(u.blocked[endpoint{tcpProtocol, c.DedicatedTCP[0]}], ErrTargetConflict) || u.blocked[endpoint{tcpProtocol, c.DedicatedTCP[1]}] != nil {
		t.Fatal(u.blocked)
	}
}

func TestUDPPortIsolation(t *testing.T) {
	c := systemConfig("")
	c.DedicatedUDP = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9000")}
	u := newInventory(c.Reserved)
	u.firewall(c, "udp dport 53 dnat ip to 192.0.2.3:9000", "rule", false)
	if !errors.Is(u.blocked[endpoint{udpProtocol, c.DedicatedUDP[0]}], ErrTargetConflict) {
		t.Fatal("DNAT to same dedicated UDP port on another address")
	}
}
