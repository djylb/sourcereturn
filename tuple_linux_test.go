//go:build linux && !android

package sourcereturn

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	bareSuite  = "bare"
	churnSuite = "churn"
	echoEnv    = "SOURCERETURN_ECHO"
)

// limitedKernel makes nft refuse the expressions that a small firmware has no
// modules for. The returned function installs them.
func limitedKernel(t *testing.T) func() {
	t.Helper()
	tool, err := exec.LookPath(nftTool)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	module := filepath.Join(dir, "module")
	script := `#!/bin/sh
[ "$1" = -f ] || exec ` + tool + ` "$@"
rules=$(cat)
case $rules in *"socket transparent"*|*"tproxy ip"*) [ -e ` + module + ` ] || { echo "Error: Could not process rule: No such file or directory" >&2; exit 1; };; esac
printf '%s\n' "$rules" | ` + tool + ` "$@"
`
	if err = os.WriteFile(filepath.Join(dir, nftTool), []byte(script), 0700); err != nil { //nolint:gosec // The test runs this tool.
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return func() {
		if err := os.WriteFile(module, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func testLimitedKernel(t *testing.T, ns string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 110*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	pid := setupLAN(ctx, t, run)
	enableWAN(run)
	install := limitedKernel(t)
	d := openTest(ctx, t, lanConfig(t.TempDir()))
	own := func() string {
		return run("nft", "-a", "-t", "list", "table", "inet", (&ipSourceObjects{cfg: d.cfg}).name())
	}
	sources := []netip.Addr{netip.MustParseAddr(clientIPv4), netip.MustParseAddr(clientIPv6)}
	for i, src := range sources {
		testForwardedFamily(ctx, t, d, run, ns, pid, i, src)
	}
	rewriteMarks(run)
	interceptUDP(ctx, t, run)
	observe := func() string {
		t.Helper()
		if _, err := d.observe(ctx, true); err != nil {
			t.Fatal(err)
		}
		return own()
	}
	// The kernel still refuses. One attempt is enough.
	before := observe()
	if after := observe(); strings.Contains(after, "tproxy") || after != before {
		t.Fatal(before, after)
	}
	install()
	linuxHost(t, d).refused = false
	before = observe()
	if after := observe(); !strings.Contains(after, "tproxy") || after != before {
		t.Fatal(before, after)
	}
	for i, src := range sources {
		testForwardedFamily(ctx, t, d, run, ns, pid, i, src)
	}
	assertNoLeak(t, run)
}

func assertNoLeak(t *testing.T, run func(string, ...string) string) {
	t.Helper()
	if out := run("nft", "list", "chain", "inet", "foreign", "leak"); strings.Count(out, "counter packets 0 ") != 2 {
		t.Error(out)
	}
}

// Replace the table while connections open. Not one answer may miss it.
func testChurn(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	run := namespaceRunner(ctx, t)
	pid := setupLAN(ctx, t, run)
	enableWAN(run)
	d := openTest(ctx, t, lanConfig(t.TempDir()))
	sources := []string{clientIPv4, clientIPv6}
	idle := make([]net.Conn, len(sources))
	for i, target := range d.cfg.Forwarded[0].TCP {
		startEcho(ctx, t, pid, target)
		idle[i] = dialEcho(ctx, t, d, sources[i], target)
	}
	var group sync.WaitGroup
	stop := make(chan struct{})
	for i, target := range d.cfg.Forwarded[0].TCP {
		for range 2 {
			group.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						if c := dialEcho(ctx, t, d, sources[i], target); c != nil {
							checkClose(t, c, nil)
						}
					}
				}
			})
		}
	}
	h := linuxHost(t, d)
	for range 30 {
		if err := replaceTable(ctx, h); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	group.Wait()
	assertNoLeak(t, run)
	testUnregistered(ctx, t, d, run)
	for i, c := range idle {
		// The set alone recognizes a connection that outlived its record.
		run("conntrack", "-D", "-f", []string{ipv4Name, ipv6Name}[i], "-p", "tcp", "--dport", "9000")
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("K")); err != nil {
			t.Fatal(err)
		}
		expectByte(t, c, 'K')
		checkClose(t, c, nil)
	}
	assertNoLeak(t, run)
}

func replaceTable(ctx context.Context, h *linuxSourceHost) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now, err := h.driver.inspect(ctx)
	if err != nil {
		return err
	}
	return h.assign(ctx, now)
}

// A connection that cannot be registered fails at once and with the reason.
// It sends nothing, and the others continue after the repair.
func testUnregistered(ctx context.Context, t *testing.T, d *Dialer, run func(string, ...string) string) {
	t.Helper()
	d.inspection.Lock()
	run("nft", "delete", "table", "inet", (&ipSourceObjects{cfg: d.cfg}).name())
	start := time.Now()
	_, err := d.DialContext(ctx, netip.MustParseAddr(clientIPv4), d.cfg.Forwarded[0].TCP[0])
	d.inspection.Unlock()
	if !errors.Is(err, unix.ENOENT) || !strings.Contains(err.Error(), "register LAN flow") || time.Since(start) > 2*time.Second {
		t.Fatal(err, time.Since(start))
	}
	if _, err = d.observe(ctx, true); err != nil {
		t.Fatal(err)
	}
}

func dialEcho(ctx context.Context, t *testing.T, d *Dialer, source string, target netip.AddrPort) net.Conn {
	t.Helper()
	c, err := d.DialContext(ctx, netip.MustParseAddr(source), target)
	if err != nil {
		t.Error(err)
		return nil
	}
	if err = c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Error(err)
	}
	seen := make([]byte, len(c.LocalAddr().String()))
	if _, err = io.ReadFull(c, seen); err != nil || string(seen) != c.LocalAddr().String() {
		t.Error(string(seen), c.LocalAddr(), err)
	}
	return c
}

func startEcho(ctx context.Context, t *testing.T, pid string, target netip.AddrPort) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "nsenter", "-t", pid, "-n", "--", testExecutable(t), "-test.run=^TestEchoPeer$", "-test.timeout=100s")
	cmd.Env = append(os.Environ(), echoEnv+"="+target.String())
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal(line, err)
	}
}

// TestEchoPeer tells each client its address and returns what it sends.
func TestEchoPeer(t *testing.T) {
	target := os.Getenv(echoEnv)
	if target == "" {
		t.Skip("requires the namespace peer environment")
	}
	l, err := net.Listen("tcp", target) //nolint:noctx // The parent ends this process.
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if _, e = io.WriteString(c, c.RemoteAddr().String()); e == nil {
					_, _ = io.Copy(c, c)
				}
			}()
		}
	}()
	if _, err = os.Stdout.WriteString("ready\n"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = l.Close()
}

// The cleanup of a crash works after an update that changed the rules.
func TestJournalOfAnotherPlan(t *testing.T) {
	cfg := lanConfig("/example")
	cfg.Table, cfg.Priority, cfg.MarkBit = 10001, 200, 4
	const token = "00000007000000000000000000000000"
	table := func(comment, rule string) string {
		return "table inet sourcereturn_10001 { # handle 7\n\tcomment \"" + comment + "\"\n\tchain receive { # handle 1\n\t\t" + rule + " # handle 2\n\t}\n}\n"
	}
	for snapshot, valid := range map[string]bool{
		table(token, "socket transparent 1 meta mark set 4"):         true,
		table("another owner", "meta mark set 4"):                    false,
		strings.Replace(table(token, "accept"), "10001", "10002", 1): false,
	} {
		h := linuxSourceHost{dir: cfg.StateDir}
		j := sourceJournal{Config: cfg, Token: token, Namespace: "ns"}
		j.record(returnNFT, snapshot)
		if err := h.loadJournal(j); (err == nil) != valid {
			t.Error(snapshot, err)
		}
	}
}
