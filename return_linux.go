//go:build linux && !android

package sourcereturn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/djylb/cfgfile/statefile"
)

const (
	supported      = true
	commandTimeout = 4 * time.Second
)

type linuxSourceHost struct {
	mu sync.Mutex
	returnObjects
	files      journalFiles
	dir        string
	interfaces func() ([]netip.Addr, error)
	release    func()
}

// An abstract socket claim is released on crash and scoped to this netns.
func sourceClaim(ctx context.Context, files statefile.OSFS) (func(), error) {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", "@sourcereturn")
	if err != nil {
		return nil, fmt.Errorf("%w: cannot claim transparent return in this network namespace: %w", ErrConflict, err)
	}
	lock, err := files.Lock("sourcereturn.lock")
	if err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("state directory claim: %w", err)
	}
	return func() { _ = lock.Close(); _ = l.Close() }, nil
}

func openSourceHost(ctx context.Context, c Reservation) (sourceHost, error) {
	c.StateDir = filepath.Clean(c.StateDir)
	files := statefile.OSFS{Root: c.StateDir}
	release, err := sourceClaim(ctx, files)
	if err != nil {
		return nil, err
	}
	h := &linuxSourceHost{release: release, files: files, dir: c.StateDir, interfaces: c.InterfaceAddrs}
	keep := false
	defer func() {
		if !keep {
			release()
		}
	}()
	ns, err := h.recover(ctx)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	h.setState(sourceJournal{Config: c, Token: hex.EncodeToString(nonce[:]), Namespace: ns})
	if err = h.preflight(ctx); err != nil {
		return nil, err
	}
	if _, err = h.install(ctx); err == nil {
		err = ctx.Err()
	}
	if err == nil {
		h.state.Active = true
		err = h.save(h.state)
	}
	if err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		return nil, errors.Join(err, h.cleanup(cctx))
	}
	keep = true
	return h, nil
}

// Recover releases a crashed reservation in its original network namespace.
// A missing journal in an absolute state directory succeeds on Linux.
func Recover(ctx context.Context, stateDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !filepath.IsAbs(stateDir) {
		return fmt.Errorf("%w: recovery requires an absolute state directory", fs.ErrInvalid)
	}
	stateDir = filepath.Clean(stateDir)
	files := statefile.OSFS{Root: stateDir}
	if _, err := files.ReadFile(returnJournal); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	release, err := sourceClaim(ctx, files)
	if err != nil {
		return err
	}
	defer release()
	h := &linuxSourceHost{files: files, dir: stateDir, release: release}
	_, err = h.recover(ctx)
	return err
}

func (h *linuxSourceHost) setState(j sourceJournal) {
	h.state = j
	h.driver = &ipSourceObjects{cfg: j.Config, token: j.Token}
}

func (h *linuxSourceHost) check(ctx context.Context) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.release == nil {
		return false, net.ErrClosed
	}
	if err := h.validateHost(); err != nil {
		return false, err
	}
	if err := h.checkLegacy(ctx); err != nil {
		return false, err
	}
	if err := h.checkMarks(ctx, true); err != nil {
		return false, err
	}
	return h.install(ctx)
}

func (h *linuxSourceHost) cleanup(ctx context.Context) error {
	// Leave foreign connections and all other mark bits alone. With a
	// dedicated backend, the mark AND the original endpoint denote these flows.
	err := h.releaseObjects(ctx)
	if err != nil {
		return err
	}
	return h.removeJournal()
}

func (h *linuxSourceHost) releaseObjects(ctx context.Context) error {
	return h.returnObjects.release(ctx, func(verified bool) error {
		// Legacy xtables can use the bit independently of our private
		// identities. A conflict permits only a read for natural expiry.
		conflicts := errors.Join(h.checkLegacy(ctx), h.checkMarks(ctx, true))
		for _, ap := range h.state.Config.DedicatedTargets {
			if err := h.clearMarks(ctx, ap, verified && conflicts == nil); err != nil {
				return errors.Join(err, conflicts)
			}
		}
		return nil
	})
}

func (h *linuxSourceHost) close(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.release == nil {
		return nil
	}
	if err := h.cleanup(ctx); err != nil {
		return err
	}
	h.release()
	h.release = nil
	return nil
}

func returnCommand(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...) //nolint:gosec // Call sites select a fixed administration tool and pass arguments without a shell.
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.Output()
	if err != nil {
		if ctxErr := cctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("transparent return %s: %w", name, ctxErr)
		}
		return "", fmt.Errorf("transparent return %s: %w", name, err)
	}
	return string(b), nil
}

func (h *linuxSourceHost) preflight(ctx context.Context) error {
	c := h.state.Config
	if err := h.validateHost(); err != nil {
		return err
	}
	if err := h.checkLegacy(ctx); err != nil {
		return err
	}
	for _, kind := range []int{returnRoute, returnRoute6} {
		if c.wants(kind) {
			if err := probeSocket(kind == returnRoute6, c.MarkBit); err != nil {
				return err
			}
		}
	}
	return h.checkMarks(ctx, false)
}

func (h *linuxSourceHost) checkLegacy(ctx context.Context) error {
	// Legacy xtables rules are invisible to nft. Inspect each loaded
	// legacy family; a host missing its reader fails preflight.
	for _, p := range []struct{ file, tool string }{{"/proc/net/ip_tables_names", "iptables-legacy-save"}, {"/proc/net/ip6_tables_names", "ip6tables-legacy-save"}} {
		b, e := os.ReadFile(p.file)
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if len(strings.TrimSpace(string(b))) == 0 {
			continue
		}
		out, e := returnCommand(ctx, "", p.tool)
		if e != nil {
			return e
		}
		table := "?"
		for line := range strings.Lines(strings.ToLower(out)) {
			if v, ok := strings.CutPrefix(line, "*"); ok {
				table = ruleName(strings.TrimSpace(v))
			}
			chain := "?"
			if v, ok := strings.CutPrefix(line, "-a "); ok {
				word, _, _ := strings.Cut(v, " ")
				chain = ruleName(word)
			}
			if (&ipSourceObjects{cfg: h.state.Config}).dnatConflict(line) {
				return fmt.Errorf("%w: legacy DNAT conflicts with dedicated backend (%s table %s chain %s)", ErrConflict, p.tool, table, chain)
			}
			if legacyMarkConflict(line, h.state.Config.MarkBit) {
				return fmt.Errorf("%w: legacy rule overlaps or obscures return mark (%s table %s chain %s)", ErrConflict, p.tool, table, chain)
			}
		}
	}
	return nil
}

func (h *linuxSourceHost) validateHost() error {
	c := h.state.Config
	addrs, err := h.interfaces()
	if err != nil {
		return err
	}
	for _, t := range c.DedicatedTargets {
		if !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap() == t.Addr() }) {
			return fmt.Errorf("%w: transparent backend %s is not assigned in this network namespace", ErrConflict, t)
		}
	}

	// The injected visitor is reached normally through an external
	// interface but arrives at the backend over loopback. Strict RPF
	// on lo cannot validate that asymmetric ingress.
	if c.wants(returnRoute) {
		var rpf int
		for _, name := range []string{"all", "lo"} {
			v, e := os.ReadFile("/proc/sys/net/ipv4/conf/" + name + "/rp_filter") //nolint:gosec // Only the all and lo sysctls are inspected.
			if e != nil {
				return e
			}
			n, e := strconv.Atoi(strings.TrimSpace(string(v)))
			if e != nil || n < 0 || n > 2 {
				return fmt.Errorf("%w: cannot verify loopback reverse path filtering", fs.ErrInvalid)
			}
			rpf = max(rpf, n)
		}
		if rpf == 1 {
			return fmt.Errorf("%w: strict loopback rp_filter conflicts with transparent TCP; backend requires a verified asymmetric return path", ErrConflict)
		}
	}
	return checkTableNames(c.Table)
}

func checkTableNames(table uint32) error {
	paths := []string{"/etc/iproute2/rt_tables", "/usr/lib/iproute2/rt_tables"}
	for _, d := range []string{"/etc/iproute2/rt_tables.d", "/usr/lib/iproute2/rt_tables.d"} {
		entries, err := os.ReadDir(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".conf") {
				paths = append(paths, filepath.Join(d, entry.Name()))
			}
		}
	}
	for _, p := range paths {
		b, e := os.ReadFile(p) //nolint:gosec // Paths come exclusively from the system routing table directories.
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		for line := range strings.Lines(string(b)) {
			content, _, _ := strings.Cut(line, "#")
			fields := strings.Fields(content)
			if len(fields) == 0 {
				continue
			}
			n, e := strconv.ParseUint(fields[0], 0, 32)
			if e != nil {
				return fmt.Errorf("cannot verify reserved routing table number in %s: %w", p, e)
			}
			if uint32(n) == table {
				return fmt.Errorf("%w: routing table %d is already reserved in %s", ErrConflict, n, p)
			}
		}
	}
	return nil
}
