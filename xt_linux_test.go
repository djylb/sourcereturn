//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/djylb/sourcereturn/netown"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func testXT(t *testing.T, ns, suite string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	pid := setupLAN(ctx, t, run)
	enableWAN(run)
	run("nft", "flush", "chain", "inet", "foreign", "nat")
	run("nft", "flush", "chain", "inet", "foreign", "pre")
	suffix := legacySuffix
	switch suite {
	case "xt" + compatSuffix:
		suffix = compatSuffix
	case "xt" + legacySuffix:
	default:
		t.Fatal("unrecognized suite")
	}
	if suffix == legacySuffix {
		testXTLock(ctx, t)
	}
	dir := setupXT(t, run, suffix)
	cfg := lanConfig(t.TempDir())
	old := os.Getenv("PATH")
	t.Setenv("PATH", dir)
	d, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer checkClose(t, d, nil)
	if d.cfg.Firewall != suffix {
		t.Fatal(d.cfg.Firewall)
	}
	t.Setenv("PATH", old)
	for i, src := range []string{clientIPv4, clientIPv6} {
		testForwardedFamily(ctx, t, d, run, ns, pid, i, netip.MustParseAddr(src))
	}
	if out := run("nft", "list", "chain", "inet", "foreign", "leak"); strings.Count(out, "counter packets 0 ") != 2 {
		t.Error(out)
	}
	checkClose(t, d, nil)
	for _, v6 := range []bool{false, true} {
		out := run(xtTool(suffix, v6) + "-save")
		if strings.Contains(out, "-j SR") || !strings.Contains(out, "MASQUERADE") {
			t.Fatal(out)
		}
	}
	cfg.Firewall = suffix
	testXTLimit(ctx, t, cfg, run)
	testXTDispute(ctx, t, cfg, run)
}

func setupXT(t *testing.T, run func(string, ...string) string, suffix string) string {
	t.Helper()
	dir := t.TempDir()
	for _, v6 := range []bool{false, true} {
		tool := xtTool(suffix, v6)
		run(tool, "-t", "mangle", "-A", "PREROUTING", "-j", "MARK", "--set-mark", "0x4a5")
		run(tool, "-t", "mangle", "-A", "OUTPUT", "-j", "MARK", "--set-mark", "0x4a5")
		run(tool, "-t", "nat", "-A", "POSTROUTING", "-o", "lan0", "-j", "MASQUERADE")
		for _, hook := range []string{xtPre, xtOut} {
			for _, proto := range []string{tcpProtocol, udpProtocol} {
				run(tool, "-t", "nat", "-A", hook, "-p", proto, "-j", "REDIRECT", "--to-ports", "7778")
			}
		}
		for _, op := range []string{"-save", "-restore"} {
			path, err := exec.LookPath(tool + op)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Symlink(path, filepath.Join(dir, tool+op)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func TestMissingSetSupport(t *testing.T) {
	for _, cause := range []error{unix.EPROTONOSUPPORT, unix.EINVAL, unix.Errno(4098)} {
		err := netown.Diagnostic("set", setSupport(&netlink.OpError{Op: "receive", Err: cause}))
		if !errors.Is(err, ErrToolMissing) || !errors.Is(err, cause) || !strings.Contains(err.Error(), "ipset") {
			t.Errorf("%v: %v", cause, err)
		}
	}
	if err := setSupport(unix.EPERM); !errors.Is(err, unix.EPERM) || errors.Is(err, ErrToolMissing) {
		t.Errorf("another failure: %v", err)
	}
}
