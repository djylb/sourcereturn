//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/djylb/sourcereturn/netown"
)

// testCollision puts objects of another program under the numbers in use,
// as two programs without a common order of allocation do.
func testCollision(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	setupLAN(ctx, t, run)
	for _, foreign := range []struct{ list, object, mark string }{
		{routeKind, "203.0.113.0/24 dev lan0 table TABLE", "203.0.113.0/24"},
		{ruleKind, "fwmark 0x2/0x2 priority PRIORITY lookup main", "fwmark 0x2/0x2"},
		{ruleKind, "fwmark 0x55 priority 77 lookup TABLE", "fwmark 0x55"},
	} {
		cfg := lanConfig(t.TempDir())
		cfg.InterfaceAddrs = SystemInterfaceAddrs
		h, err := openSourceHost(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		old := h.routing
		table := strconv.FormatUint(uint64(old.Table), 10)
		object := strings.Fields(strings.NewReplacer("TABLE", table, "PRIORITY", strconv.FormatUint(uint64(old.Priority), 10)).Replace(foreign.object))
		change := func(op string) { run("ip", append([]string{"-4", foreign.list, op}, object...)...) }
		change("add")
		if _, err = h.inspectLive(ctx, true, time.Now(), cfg.targets()); !errors.Is(err, ErrConflict) {
			t.Fatal(foreign, "not noticed", err)
		}
		// The process ends without any cleanup.
		h.release()
		if err = Recover(ctx, cfg.StateDir); err != nil {
			t.Fatal(foreign, "recovery", err)
		}
		left := run("ip", "-4", ruleKind) + run("ip", "-4", "route", "show", "table", "all")
		if !strings.Contains(left, foreign.mark) || strings.Contains(left, "iif lan0") || strings.Contains(left, "local default") {
			t.Fatalf("%v: left\n%s", foreign, left)
		}
		if status, e := InspectCleanup(cfg.StateDir); e != nil || status.Pending {
			t.Fatal(foreign, status, e)
		}
		if h, err = openSourceHost(ctx, cfg); err != nil {
			t.Fatal(foreign, "open again", err)
		}
		if now := h.routing; now.Table == old.Table && now.Priority == old.Priority {
			t.Fatal(foreign, "same numbers", now)
		}
		if err = h.close(ctx); err != nil {
			t.Fatal(err)
		}
		change("del")
	}
	testAnnounced(ctx, t)
	testInventory(ctx, t, run)
	testCompatibleOnly(ctx, t, run)
}

// testCompatibleOnly reads the rules on a host without nft. The compatible
// iptables is silent about tables of others, and so must not be trusted.
func testCompatibleOnly(ctx context.Context, t *testing.T, run func(string, ...string) string) {
	t.Helper()
	tools := t.TempDir()
	for _, name := range []string{"iptables-nft-save", "ip6tables-nft-save", "iptables-legacy-save", "ip6tables-legacy-save"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Symlink(path, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (string, error) {
		t.Helper()
		all := os.Getenv("PATH")
		if err := os.Setenv("PATH", tools); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Setenv("PATH", all) }()
		var text strings.Builder
		err := netown.VisitAllRules(ctx, func(l netown.RuleLine) { text.WriteString(l.Text) })
		return text.String(), err
	}
	refused := func(what string) {
		t.Helper()
		if _, err := read(); !errors.Is(err, ErrToolMissing) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	refused("table of another family")
	run("nft", "flush", "ruleset")
	run("iptables-nft", "-t", xtMangle, "-A", xtOut, "-j", "MARK", "--or-mark", "0x800")
	if text, err := read(); err != nil || !strings.Contains(text, "0x800") {
		t.Fatal("rules of iptables alone", text, err)
	}
	run("nft", "add", "table", "ip", "foreign")
	refused("table with another name")
	run("nft", "delete", "table", "ip", "foreign")
	run("nft", "add", ruleKind, "ip", xtMangle, xtOut, "ct", "state", "new", "accept")
	refused("table with a foreign rule")
}

// testAnnounced checks that nobody else gets the numbers while the
// dialer runs, even if its objects are gone for a moment.
func testAnnounced(ctx context.Context, t *testing.T) {
	t.Helper()
	d := openTest(ctx, t, lanConfig(t.TempDir()))
	u := netown.NewInventory(Reservations{})
	if err := u.UseAnnounced(""); err != nil {
		t.Fatal(err)
	}
	r := d.Resources()
	if u.Tables[r.Table] == "" || u.Priorities[r.Priority] == "" || u.MarkError(r.MarkBit) == nil {
		t.Fatal("not announced", r, u)
	}
	checkClose(t, d, nil)
	u = netown.NewInventory(Reservations{})
	if err := u.UseAnnounced(""); err != nil || len(u.Tables) != 0 {
		t.Fatal("announcement stayed", u.Tables, err)
	}
}

// testInventory has one user of every kind that the inventory must find.
func testInventory(ctx context.Context, t *testing.T, run func(string, ...string) string) {
	t.Helper()
	run("ip", "-6", ruleKind, "add", "priority", "77", "fwmark", "0x40/0x40", "lookup", "4321")
	run("ip", "-4", routeKind, "add", "blackhole", "default", "table", "4322")
	run("nft", "add", ruleKind, "inet", "foreign", "pre", "meta", "mark", "set", "meta", "mark", "|", "0x80")
	run("nft", "add", ruleKind, "inet", "foreign", "pre", "accept", "comment", `"a mark in words"`)
	run("iptables-legacy", "-t", xtMangle, "-A", xtOut, "-j", "MARK", "--or-mark", "0x100")
	withdraw, err := netown.Announce(ctx, "somebody", netown.Numbers{Mark: 0x200, Tables: netown.Range{First: 4323, Count: 2}, Priorities: netown.Range{First: 78, Count: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer withdraw()
	u, err := netown.ReadInventory(ctx, netown.Scan{Reserved: Reservations{MarkMask: 0x400}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{4321, 4322, 4323, 4324, 255} {
		if u.Tables[id] == "" {
			t.Error("table", id)
		}
	}
	for _, id := range []uint32{77, 78, netown.MainPriority} {
		if u.Priorities[id] == "" {
			t.Error("priority", id)
		}
	}
	const expected = 0xff0003 | 0x7c0 // of setupLAN and of this test
	for bit := uint32(1); bit != 0; bit <<= 1 {
		if used := u.MarkError(bit) != nil; used != (bit&expected != 0) {
			t.Errorf("mark %#x: %v", bit, u.MarkError(bit))
		}
	}
}
