//go:build linux && !android

package sourcereturn

import (
	"context"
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
	"github.com/djylb/lifecycle"
)

const claimName = "@sourcereturn"

const commandTimeout = 4 * time.Second

type dialerPlatform struct {
	paused, renewalErr error
	updates            chan struct{}
	pauseSince         time.Time
	inspection         sync.Mutex
}

func (s *dialerPlatform) pauseLocked() error {
	if s.paused == nil && s.renewalErr == nil {
		return nil
	}
	return errors.Join(ErrTemporary, s.paused, s.renewalErr)
}

type linuxSourceHost struct {
	mu      sync.Mutex
	repairs [repairLimit]time.Time
	epoch   uint64
	returnObjects

	members    lanMembers
	routing    Resources // immutable while TCP dials run concurrently with UDP updates
	files      journalFiles
	dir        string
	interfaces func() ([]netip.Addr, error)
	release    func()
}

// An abstract socket claim is released on crash and scoped to this netns.
func sourceClaim(ctx context.Context, files statefile.OSFS) (func(), error) {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", claimName)
	if err != nil {
		return nil, &CheckError{Reason: ErrOwnerConflict, Object: "network namespace", Err: errors.Join(ErrConflict, err)}
	}
	lock, err := files.Lock("sourcereturn.lock")
	if err != nil {
		_ = l.Close()
		return nil, diagnostic("state directory claim", err)
	}
	return func() { _ = lock.Close(); _ = l.Close() }, nil
}

// open is the platform implementation of Open.
func open(ctx context.Context, cfg Config) (*Dialer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" {
		return nil, fmt.Errorf("%w: a state directory is required", ErrInvalid)
	}
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = time.Second
	}
	if cfg.InterfaceAddrs == nil {
		cfg.InterfaceAddrs = SystemInterfaceAddrs
	}
	cfg.Forwarded = cloneLAN(cfg.Forwarded)
	cfg.DedicatedTCP = slices.Clone(cfg.DedicatedTCP)
	cfg.DedicatedUDP = slices.Clone(cfg.DedicatedUDP)
	h, err := openSourceHost(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s := &Dialer{host: h, cfg: h.state.Config, live: make(map[*sourceConn]struct{}), done: make(chan struct{}),
		scope: lifecycle.New(context.WithoutCancel(ctx), lifecycle.CancelOnError())}

	s.guarded.Store(h.state.Guard.Token != "")
	notices := s.notifications()
	if len(cfg.Forwarded) > 0 {
		err = s.scope.Go("LAN lease renewal", func(ctx context.Context) error {
			return s.renewLeases(ctx, notices, h.members.renew)
		})
	}
	if err == nil {
		err = s.scope.Go("sourcereturn monitor", func(ctx context.Context) error { return s.watch(ctx, notices) })
	}
	if err != nil {
		s.scope.Close(err)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		return nil, errors.Join(err, h.close(cleanup))
	}
	return s, nil
}

// A runtime conflict fences this reservation.
// Fence admissions before waiting for pending sockets, then release every
// object whose ownership can still be verified.
func (s *Dialer) withdraw(ctx context.Context, cause error) {
	s.mu.Lock()
	s.fault = cause
	s.stopLocked()
	s.mu.Unlock()
	s.scope.Close(nil)
	s.pending.Wait()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	_ = s.closeHost(cleanup) // Err retains both the conflict and any cleanup failure.
	s.finish()
}

func openSourceHost(ctx context.Context, c Config) (*linuxSourceHost, error) {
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
		return nil, &CheckError{Reason: ErrCleanupRequired, Object: "journal", Err: err}
	}
	c.Firewall = c.chooseFirewall(ctx)
	report := evaluate(ctx, c, h.state, nil)
	if err = report.result(); err != nil {
		return nil, err
	}
	c.LANMark = report.Resources.LANMark
	c.Table, c.Priority, c.MarkBit = report.Resources.Table, report.Resources.Priority, report.Resources.MarkBit
	c.Reserved = Reservations{}
	h.setState(sourceJournal{Config: c, Token: newToken(), Namespace: ns, Guard: h.state.Guard})
	_, err = h.install(ctx)
	if temporary(err) {
		err = bounded(ctx, func(ctx context.Context) error { _, e := h.install(ctx); return e })
	}
	if err == nil {
		_, err = h.ensureGuard(ctx)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		h.state.Active = len(c.DedicatedTCP) > 0
		err = h.save(h.state)
	}
	if err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		return nil, errors.Join(err, h.cleanup(cctx))
	}
	h.routing = c.resources()

	keep = true
	return h, nil
}

// recoverState is the platform implementation of Recover.
func recoverState(ctx context.Context, stateDir string) error {
	return recoverDir(ctx, stateDir, false)
}
func removeUDPGuard(ctx context.Context, stateDir string) error {
	return recoverDir(ctx, stateDir, true)
}
func recoverDir(ctx context.Context, stateDir string, remove bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !filepath.IsAbs(stateDir) {
		return fmt.Errorf("%w: recovery requires an absolute state directory", ErrInvalid)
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
	if err != nil {
		return err
	}
	if remove {
		return h.removeGuard(ctx)
	}
	_, err = h.ensureGuard(ctx)
	return err
}

func (h *linuxSourceHost) plan() *ipSourceObjects {
	return h.state.plan(&h.members)
}

func (h *linuxSourceHost) setState(j sourceJournal) {
	h.state = j
	p := h.plan()
	h.driver = p
	h.members.mu.Lock()
	defer h.members.mu.Unlock()
	h.members.plan = p
	if len(j.Config.Forwarded) > 0 && h.members.keys == nil {
		h.members.keys = make(flowKeys)
	}
}

func (h *linuxSourceHost) inspectLive(ctx context.Context, repair bool, now time.Time, active Targets) (bool, error) {
	h.mu.Lock()
	if h.release == nil {
		h.mu.Unlock()
		return false, net.ErrClosed
	}
	if h.state.Next != nil {
		if _, err := h.resolveNFT(ctx); err != nil {
			h.mu.Unlock()
			return false, err
		}
	}
	if h.state.Previous != nil {
		if err := h.resumeGrowth(ctx); err != nil {
			h.mu.Unlock()
			return false, err
		}
	}
	driver, cfg, epoch := h.driver, h.state.Config, h.epoch
	h.mu.Unlock()
	// Inspection reads the immutable plan only. Admissions and closes
	// may update the live keys while the system tools run.
	current, err := driver.inspect(ctx)
	if err == nil {
		err = h.checkConfig(ctx, cfg, &active, nil)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if driver != h.driver || epoch != h.epoch || h.release == nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return h.repair(ctx, current, repair, now)
}

func (h *linuxSourceHost) cleanup(ctx context.Context) error {
	// Leave foreign connections and all other mark bits alone. With a
	// dedicated backend, the mark AND the original endpoint denote these flows.
	if _, err := h.resolveNFT(ctx); err != nil {
		return err
	}
	if h.state.Token == "" {
		return nil
	}
	err := h.releaseObjects(ctx)
	if err != nil {
		return err
	}
	return h.finishJournal()
}

func (h *linuxSourceHost) releaseObjects(ctx context.Context) error {
	return h.returnObjects.release(ctx, func(verified bool) error {
		// Legacy xtables can use the bit independently of our private
		// identities. A conflict permits only a read for natural expiry.
		conflicts := h.checkConfig(ctx, h.state.Config, nil, nil)
		if err := h.clearMarks(ctx, verified && conflicts == nil); err != nil {
			return errors.Join(err, conflicts)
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
	h.members.mu.Lock()
	h.members.closed = true
	h.members.mu.Unlock()
	if err := h.cleanup(ctx); err != nil {
		return err
	}
	// A firewall reload may have removed the guard since the last tick.
	if _, err := h.ensureGuard(ctx); err != nil {
		return err
	}
	h.release()
	h.release = nil
	return nil
}

func returnCommand(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := adminCommand(cctx, name)
	if cmd == nil {
		return "", ErrInvalid
	}
	cmd.Args = append(cmd.Args, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.Output()
	if err != nil {
		if ctxErr := cctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("%s: %w", name, ctxErr)
		}
		return "", diagnostic(name, err)
	}
	return string(b), nil
}

func (u *inventory) legacy(ctx context.Context, c Config) error {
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
			u.firewall(c, line, fmt.Sprintf("%s table %s chain %s", p.tool, table, chain), true)
		}
	}
	return nil
}

func checkRPF() error {
	// The injected visitor is reached normally through an external
	// interface but arrives at the backend over loopback. Strict RPF
	// on lo cannot validate that asymmetric ingress.

	var rpf int
	for _, name := range []string{"all", "lo"} {
		v, e := fs.ReadFile(os.DirFS("/proc/sys/net/ipv4/conf"), name+"/rp_filter")
		if e != nil {
			return e
		}
		n, e := strconv.Atoi(strings.TrimSpace(string(v)))
		if e != nil || n < 0 || n > 2 {
			return fmt.Errorf("%w: cannot verify loopback reverse path filtering", ErrInvalid)
		}
		rpf = max(rpf, n)
	}
	if rpf == 1 {
		return conflict(ErrStrictRPF, "max(all,lo).rp_filter = 1")
	}
	return nil
}

func (u *inventory) tableNames() error {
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
		b, e := fs.ReadFile(os.DirFS("/"), strings.TrimPrefix(p, "/"))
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
			u.tables[uint32(n)] = p
		}
	}
	return nil
}

func cloneLAN(list []Forwarded) []Forwarded {
	out := slices.Clone(list)
	for i, f := range out {
		out[i].TCP = slices.Clone(f.TCP)
		out[i].UDP = slices.Clone(f.UDP)
	}
	return out
}

// Use a closed list of executable names. Each variant needs its own
// argv[0] because a distribution may use one multicall binary.
func adminCommand(ctx context.Context, name string) *exec.Cmd {
	switch name {
	case "nft":
		return exec.CommandContext(ctx, "nft")
	case "iptables-save":
		return exec.CommandContext(ctx, "iptables-save")
	case "iptables-restore":
		return exec.CommandContext(ctx, "iptables-restore")
	case "iptables-legacy-save":
		return exec.CommandContext(ctx, "iptables-legacy-save")
	case "iptables-legacy-restore":
		return exec.CommandContext(ctx, "iptables-legacy-restore")
	case "iptables-nft-save":
		return exec.CommandContext(ctx, "iptables-nft-save")
	case "iptables-nft-restore":
		return exec.CommandContext(ctx, "iptables-nft-restore")
	case "ip6tables-save":
		return exec.CommandContext(ctx, "ip6tables-save")
	case "ip6tables-restore":
		return exec.CommandContext(ctx, "ip6tables-restore")
	case "ip6tables-legacy-save":
		return exec.CommandContext(ctx, "ip6tables-legacy-save")
	case "ip6tables-legacy-restore":
		return exec.CommandContext(ctx, "ip6tables-legacy-restore")
	case "ip6tables-nft-save":
		return exec.CommandContext(ctx, "ip6tables-nft-save")
	case "ip6tables-nft-restore":
		return exec.CommandContext(ctx, "ip6tables-nft-restore")
	}
	return nil
}
