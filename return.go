// Package sourcereturn dials dedicated local TCP backends using an authorized visitor address.
package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/djylb/lifecycle"
)

const (
	returnJournal  = "sourcereturn.gob"
	cleanupTimeout = 30 * time.Second
)

// ErrConflict indicates that the host cannot establish exclusive ownership
// of a reserved resource, or that the observed host state changed.
var ErrConflict = errors.New("transparent return reservation conflict")

// ErrDenied indicates that the source or target failed admission checks.
var ErrDenied = errors.New("transparent return dial denied")

// Reservation identifies resources exclusively assigned to this dialer.
// StateDir is a trusted absolute directory. DedicatedTargets must be local
// TCP endpoints isolated from ordinary DNAT, including after translation.
type Reservation struct {
	DedicatedTargets []netip.AddrPort
	StateDir         string
	// AllowSource authorizes a native visitor address. Open requires an explicit policy.
	// It can run concurrently for different dials.
	AllowSource func(netip.Addr) bool
	// InterfaceAddrs enumerates all assigned addresses, or returns an error if
	// enumeration is incomplete. Nil selects the operating system.
	InterfaceAddrs func() ([]netip.Addr, error)
	// CheckInterval controls runtime readback. Zero selects one second.
	CheckInterval time.Duration
	// Table is a private, unoccupied routing table in this namespace.
	Table uint32
	// Priority must be unoccupied and precede the main routing table.
	Priority uint32
	// MarkBit is one nonzero packet and conntrack mark bit.
	MarkBit uint32
}

// Validate checks the static reservations before host preflight.
func (c Reservation) Validate() error {
	if c.AllowSource == nil {
		return fmt.Errorf("%w: a visitor authorization policy is required", fs.ErrInvalid)
	}
	return c.validateResources()
}

func (c Reservation) validateResources() error {
	if c.CheckInterval < 0 {
		return fmt.Errorf("%w: negative check interval", fs.ErrInvalid)
	}
	if len(c.DedicatedTargets) == 0 || !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("%w: an absolute state directory and dedicated TCP endpoints are required", fs.ErrInvalid)
	}
	if c.Table == 0 || c.Table >= 252 && c.Table <= 255 || c.Priority == 0 || c.Priority >= 32766 {
		return fmt.Errorf("%w: a private routing table and priority before main are required", fs.ErrInvalid)
	}
	if c.MarkBit == 0 || c.MarkBit&(c.MarkBit-1) != 0 {
		return fmt.Errorf("%w: reserve exactly one mark bit", fs.ErrInvalid)
	}
	seen := make(map[netip.AddrPort]bool, len(c.DedicatedTargets))
	for _, a := range c.DedicatedTargets {
		if a.Addr().Is4In6() || a.Addr().Zone() != "" || a.Port() == 0 || !a.Addr().IsGlobalUnicast() && !a.Addr().IsLoopback() || seen[a] {
			return fmt.Errorf("%w: invalid or duplicate dedicated TCP endpoint %s", fs.ErrInvalid, a)
		}
		seen[a] = true
	}
	return nil
}

type sourceHost interface {
	// check restores missing owned objects and rejects foreign conflicts.
	check(ctx context.Context) (bool, error)
	close(ctx context.Context) error
	dial(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error)
}

// Dialer owns the host claim, reverse routing and all dial sockets. Its methods
// are safe for concurrent use. Use Open to obtain a live dialer and keep its pointer.
type Dialer struct {
	mu         sync.Mutex
	cleanupMu  sync.Mutex
	cleanupErr error
	host       sourceHost
	cfg        Reservation
	scope      *lifecycle.Scope
	pending    sync.WaitGroup
	live       map[*sourceConn]struct{}
	fault      error
	closed     bool
}

type sourceConn struct {
	net.Conn
	owner *Dialer
}

func (c *sourceConn) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	delete(c.owner.live, c)
	c.owner.mu.Unlock()
	return err
}

func (c *sourceConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Open completes host preflight and installation before it
// admits dials. The caller closes it after stopping the service.
func Open(ctx context.Context, cfg Reservation) (*Dialer, error) {
	if !supported {
		return nil, fmt.Errorf("transparent TCP return requires Linux: %w", errors.ErrUnsupported)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = time.Second
	}
	if cfg.InterfaceAddrs == nil {
		cfg.InterfaceAddrs = InterfaceAddrs
	}
	cfg.DedicatedTargets = slices.Clone(cfg.DedicatedTargets)
	h, err := openSourceHost(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s := &Dialer{host: h, cfg: cfg, live: make(map[*sourceConn]struct{}),
		scope: lifecycle.New(context.WithoutCancel(ctx), lifecycle.CancelOnError())}
	if err = s.scope.Go("transparent return monitor", s.watch); err != nil {
		s.scope.Close(err)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		return nil, errors.Join(err, h.close(cleanup))
	}
	return s, nil
}

func (s *Dialer) watch(ctx context.Context) error {
	tick := time.NewTicker(s.cfg.CheckInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			restored, err := s.host.check(ctx)
			if ctx.Err() != nil {
				return nil
			}
			switch {
			case err != nil:
				s.withdraw(ctx, err)
				slog.Error("transparent return stopped", "error", s.Status())
				return nil
			case restored:
				slog.Warn("transparent return restored missing owned objects")
			}
		}
	}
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
	_ = s.closeHost(cleanup) // Status retains both the conflict and any cleanup failure.
}

// Status reports a stopped watcher or an explicitly closed return path.
func (s *Dialer) Status() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fault != nil || s.cleanupErr != nil {
		return errors.Join(s.fault, s.cleanupErr)
	}
	if s.closed || s.host == nil {
		return net.ErrClosed
	}
	return nil
}

func (s *Dialer) closeHost(ctx context.Context) error {
	s.cleanupMu.Lock()
	defer s.cleanupMu.Unlock()
	err := s.host.close(ctx)
	s.mu.Lock()
	s.cleanupErr = err
	s.mu.Unlock()
	return err
}

func (s *Dialer) stopLocked() {
	for c := range s.live {
		_ = c.Conn.Close()
		delete(s.live, c)
	}
}

// DialContext binds only the authorized visitor address. The kernel chooses
// the source port; the target endpoint isolates this path from DNAT.
func (s *Dialer) DialContext(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	s.mu.Lock()
	if s.fault != nil || s.closed || s.host == nil {
		err := errors.Join(net.ErrClosed, s.fault)
		s.mu.Unlock()
		return nil, err
	}
	s.pending.Add(1)
	s.mu.Unlock()
	defer s.pending.Done()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !source.IsGlobalUnicast() || source.Zone() != "" || source.Is4In6() || source.BitLen() != target.Addr().BitLen() || source == target.Addr() || !slices.Contains(s.cfg.DedicatedTargets, target) || !s.cfg.AllowSource(source) {
		return nil, fmt.Errorf("%w: expected an authorized visitor and dedicated backend of the same address family", ErrDenied)
	}
	addrs, err := s.cfg.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("cannot verify transparent visitor against local interfaces: %w", err)
	}
	localTarget := false
	for _, a := range addrs {
		local := a.Unmap().WithZone("")
		if !local.IsValid() || local == source {
			return nil, fmt.Errorf("%w: cannot establish that the visitor address is nonlocal", ErrDenied)
		}
		localTarget = localTarget || local == target.Addr()
	}
	if !localTarget {
		return nil, fmt.Errorf("%w: dedicated target is no longer assigned locally", ErrDenied)
	}
	// Either caller cancellation or shutdown interrupts a pending dial.
	dctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.scope.Context(), cancel) //nolint:contextcheck // A pending dial is tied to both its caller and the lifetime of this reservation.
	defer func() { stop(); cancel() }()
	c, err := s.host.dial(dctx, source, target)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fault != nil || s.closed || s.host == nil {
		_ = c.Close()
		return nil, errors.Join(net.ErrClosed, s.fault)
	}
	tracked := &sourceConn{Conn: c, owner: s}
	s.live[tracked] = struct{}{}
	return tracked, nil
}

// Close fences new flows and closes active sockets before removing host
// state. Cleanup is retryable if an external conflict prevented removal.
func (s *Dialer) Close() error {
	s.mu.Lock()
	if s.scope == nil {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.stopLocked()
	s.mu.Unlock()
	s.scope.Close(nil)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.scope.Context()), cleanupTimeout)
	defer cancel()
	if err := s.scope.Wait(ctx); err != nil {
		return err
	}
	s.pending.Wait()
	return s.closeHost(ctx)
}
