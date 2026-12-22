//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func linuxHost(t *testing.T, d *Dialer) *linuxSourceHost {
	t.Helper()
	h, ok := d.host.(*linuxSourceHost)
	if !ok {
		t.Fatal("missing Linux host")
	}
	return h
}

// Leave both sockets open across a reservation change and an element-only
// flush. The next application exchange requires the restored UDP member.
func testExpansion(ctx context.Context, t *testing.T, d *Dialer, run func(string, ...string) string) {
	t.Helper()
	next := d.cfg.targets()
	next.Forwarded = cloneLAN(next.Forwarded)
	extra := netip.MustParseAddrPort("198.51.100.2:9001")
	next.Forwarded[0].TCP = append(next.Forwarded[0].TCP, extra)
	cfg := Config{Forwarded: next.Forwarded}
	reserveSecondLAN(run, &cfg)
	next.Forwarded = cfg.Forwarded
	if err := d.SetTargets(ctx, next); err != nil {
		if e, ok := errors.AsType[*exec.ExitError](err); ok {
			t.Log(string(e.Stderr))
		}
		t.Fatal("grow reservations", err)
	}
	h := linuxHost(t, d)
	h.mu.Lock()
	p := h.plan()
	h.mu.Unlock()
	visitor := netip.AddrPortFrom(netip.MustParseAddr(clientIPv4), 46600)
	f, err := d.DialUDP(ctx, visitor, next.Forwarded[1].UDP[0])
	if err != nil {
		t.Fatal(err)
	}
	checkClose(t, f, nil)
	p.endpoints(func(e lanEndpoint) {
		if e.protocol != udpProtocol || e.target != next.Forwarded[0].UDP[0] {
			return
		}
		if d.cfg.Firewall == "" {
			run("nft", "flush", "set", "inet", p.name(), e.set)
		} else {
			flushMembers(ctx, t, e.set)
		}
	})
	if err = h.members.renew(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err = inspectJournal(d.cfg.StateDir); err != nil {
		t.Fatal(err)
	}
}

func flushMembers(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	const flush = 4
	a := netlink.NewAttributeEncoder()
	a.Uint8(1, setProtocol)
	a.String(setNameAttr, name)
	data, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = exchange(ctx, unix.NETLINK_NETFILTER, netlink.Message{Header: netlink.Header{Type: unix.NFNL_SUBSYS_IPSET<<8 | flush, Flags: netlink.Request | netlink.Acknowledge}, Data: append([]byte{0, 0, 0, 0}, data...)})
	if err != nil {
		t.Fatal(err)
	}
}

func testPartialLAN(ctx context.Context, t *testing.T, d *Dialer, run func(string, ...string) string) {
	t.Helper()
	prio := strconv.FormatUint(uint64(d.Resources().Priority), 10)
	remove := func(dev string) { run("ip", "-4", "rule", "del", "priority", prio, "iif", dev) }
	remove("lan0")
	if fixed, err := d.observe(ctx, true); err != nil || !fixed {
		t.Fatal(fixed, err)
	}
	remove("lan1")
	checkClose(t, d, nil)
	if out := run("ip", "-4", "rule"); strings.Contains(out, "iif lan0") {
		t.Fatal(out)
	}
	testInterruptedLAN(ctx, t, d.cfg, run)
}

func testXTDispute(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := linuxHost(t, d)
	p := h.plan()
	tool := xtTool(cfg.Firewall, false)
	chains := p.xtPlan(false)
	disputed := chains[1].name
	run(tool, "-t", xtMangle, "-A", disputed, "-j", "RETURN")
	checkClose(t, d, ErrOwnerConflict)
	out := run(tool + "-save")
	if !strings.Contains(out, "-A "+disputed+" -j RETURN") || strings.Contains(out, chains[0].name) || strings.Contains(run("ip", "rule"), "iif lan0") {
		t.Fatal(out)
	}
	run(tool, "-t", xtMangle, "-D", disputed, "-j", "RETURN")
	checkClose(t, d, nil)
}

func testXTLimit(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	h := linuxHost(t, d)
	now := time.Unix(10000, 0)
	for i := range repairLimit + 1 {
		run(xtTool(cfg.Firewall, false), "-t", xtMangle, "-F")
		fixed, e := h.inspectLive(ctx, true, now.Add(time.Duration(i)*maxMerge), cfg.targets())
		if i < repairLimit {
			if !fixed || e != nil {
				t.Fatal(i, fixed, e)
			}
		} else if !errors.Is(e, ErrReloadLimit) {
			t.Fatal(e)
		}
	}
}

func testXTLock(ctx context.Context, t *testing.T) {
	t.Helper()
	lock, err := os.CreateTemp(t.TempDir(), "lock")
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, lock, nil)
	t.Setenv("XTABLES_LOCKFILE", lock.Name())
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	const script = "*mangle\nCOMMIT\n"
	if err = xtRestore(short, xtTool(legacySuffix, false), script); !temporary(err) {
		t.Fatal(err)
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err = xtRestore(ctx, xtTool(legacySuffix, false), script); err != nil {
		t.Fatal(err)
	}
}

func testProbeCallback(ctx context.Context, t *testing.T, d *Dialer, p Probe) {
	t.Helper()
	p.Exchange = func(ctx context.Context, _ net.Conn) error {
		if err := d.SetTargets(ctx, d.cfg.targets()); err != nil {
			return err
		}
		return unix.ENOBUFS
	}
	if err := d.CheckReturn(ctx, p); !errors.Is(err, unix.ENOBUFS) {
		t.Fatal(err)
	}
	f, err := d.DialUDP(ctx, p.Visitor, p.Target)
	if err != nil {
		t.Fatal(err)
	}
	checkClose(t, f, nil)
}

func TestWithdrawalDuringDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cfg := lanConfig("")
	h := &linuxSourceHost{state: sourceJournal{Config: cfg}}
	d := &Dialer{host: h, cfg: cfg, done: make(chan struct{})}
	target := cfg.Forwarded[0].TCP[0]
	a, dial, err := d.startAttempt(ctx, tcpProtocol, []netip.AddrPort{target}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.endAttempt(a)
	if err = d.SetUDP(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err = d.validateAttempt(dial, a); err != nil {
		t.Fatal(err)
	}
	if err = d.SetTargets(ctx, Targets{}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(dial.Err(), context.Canceled) {
		t.Fatal("dial still active")
	}
	// Simulate publication after successful preflight. Reauthorization
	// must not revive the canceled attempt.
	d.mu.Lock()
	d.applyLocked(cfg.targets())
	d.mu.Unlock()
	if err = d.validateAttempt(dial, a); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	d.updates <- struct{}{}
	cancel()
	if err = d.SetTargets(ctx, Targets{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestTemporaryReadback(t *testing.T) {
	for _, err := range []error{context.DeadlineExceeded, unix.EINTR, unix.ENOBUFS, unix.EBUSY, errMissing} {
		if !temporary(diagnostic("monitor", err)) {
			t.Fatal(err)
		}
	}
	if temporary(conflict(ErrOwnerConflict, "foreign chain")) {
		t.Fatal("foreign content")
	}
	var schedule repairSchedule
	now := time.Unix(12345, 0)
	for range 12 {
		schedule.result(now, false, unix.EINTR)
		if schedule.due.Sub(now) > maxMerge || !schedule.due.After(now) {
			t.Fatal(schedule)
		}
		now = schedule.due
	}
	schedule.result(now, false, nil)
	if !schedule.due.IsZero() || schedule.retry != 0 {
		t.Fatal(schedule)
	}
}

func TestRetainedLANMark(t *testing.T) {
	cfg := lanConfig("")
	cfg.MarkBit, cfg.LANMark = 1, 2
	u := newInventory(Reservations{MarkMask: cfg.LANMark})
	if _, err := u.choose(cfg, Resources{}); !errors.Is(err, ErrMarkInUse) {
		t.Fatal(err)
	}
}

func TestTransientDuringInstall(t *testing.T) {
	f := &vanishingRoute{}
	r := returnObjects{driver: f, state: sourceJournal{Config: fixtureConfig()}, save: func(sourceJournal) error { return nil }}
	if _, err := r.install(t.Context()); !errors.Is(err, errMissing) {
		t.Fatal(err)
	}
	if _, err := r.install(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type vanishingRoute struct{ returnFixture }

func (f *vanishingRoute) inspect(ctx context.Context) (sourceInspection, error) {
	if len(f.log) == 1 {
		f.now[returnRoute] = ""
	}
	return f.returnFixture.inspect(ctx)
}

func testInterruptedLAN(ctx context.Context, t *testing.T, cfg Config, run func(string, ...string) string) {
	t.Helper()
	cfg.InterfaceAddrs = SystemInterfaceAddrs
	for _, pending := range []bool{true, false} {
		h, err := openSourceHost(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		j := h.state
		if pending {
			j.LAN[0] = ""
			j.Pending = returnLAN + 1
			if err = h.save(j); err != nil {
				h.release()
				t.Fatal(err)
			}
		}
		run("ip", "-4", "rule", "del", "priority", strconv.FormatUint(uint64(j.Config.Priority), 10), "iif", "lan1")
		// Release the process claims without running Close, as on process exit.
		h.release()
		if err = Recover(ctx, cfg.StateDir); err != nil {
			t.Fatal(pending, err)
		}
		if out := run("ip", "-4", "rule"); strings.Contains(out, "iif lan0") {
			t.Fatal(out)
		}
	}
}

func TestRestoreWithoutWaitOption(t *testing.T) {
	dir := t.TempDir()
	const script = `#!/bin/sh
case "$*" in
 "--noflush -w 1") echo "invalid option -- w" >&2; exit 2;;
 "--noflush") exit 0;;
 *) exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "iptables-restore"), []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, root, nil)
	if err = root.Chmod("iptables-restore", 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if err = xtRestore(t.Context(), xtTool(defaultSuffix, false), ""); err != nil {
		t.Fatal(err)
	}
}
