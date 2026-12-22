// Package sourcereturn dials local and directly connected TCP and UDP backends using an
// authorized client source address as the connection's peer address.
//
// Only Linux is supported. On other operating systems Open and Recover
// return an error that matches errors.ErrUnsupported.
//
// Errors match ErrInvalid for invalid configuration or unreadable host and
// journal state, ErrConflict for ownership conflicts, ErrDenied for failed
// admission checks and net.ErrClosed for a closed dialer.
package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/lifecycle"
)

const (
	tcpProtocol    = "tcp"
	udpProtocol    = "udp"
	mainPriority   = 32766
	returnJournal  = "sourcereturn.gob"
	cleanupTimeout = 30 * time.Second
)

// ErrInvalid indicates an invalid configuration or unreadable host or journal state.
var ErrInvalid = errors.New("sourcereturn: invalid")

// ErrConflict indicates that the host cannot establish exclusive ownership
// of a reserved resource, or that the observed host state changed.
var ErrConflict = errors.New("sourcereturn: reservation conflict")

// ErrDenied indicates that the source or target failed admission checks.
var ErrDenied = errors.New("sourcereturn: dial denied")

// Forwarded identifies concrete endpoints on one directly attached network.
// Interface is the routing interface, such as the bridge master. Leave the
// entire value empty for local services alone.
type Forwarded struct {
	Interface string
	TCP, UDP  []netip.AddrPort
}

// Config identifies resources exclusively assigned to one Dialer.
// StateDir is a trusted absolute directory. Isolate dedicated endpoints
// from ordinary DNAT, including after translation.
type Config struct {
	// Forwarded endpoints share the dialer but require no dedicated port.
	Forwarded Forwarded
	// DedicatedTCP lists the local addresses and ports for DialContext.
	DedicatedTCP []netip.AddrPort
	// DedicatedUDP reserves each listed port on all local addresses of
	// its family. Open installs the late-reply guard automatically.
	DedicatedUDP []netip.AddrPort
	StateDir     string
	// AllowSource authorizes a native client source address. Open requires an explicit policy.
	// It can run concurrently for different dials.
	AllowSource func(netip.Addr) bool
	// InterfaceAddrs enumerates all assigned addresses, or returns an error if
	// enumeration is incomplete. Nil selects the operating system.
	InterfaceAddrs func() ([]netip.Addr, error)
	// CheckInterval controls runtime readback. Zero selects one second.
	CheckInterval time.Duration
	// Reserved excludes resources even when explicitly requested.
	Reserved Reservations
	// Zero selects each resource automatically.
	// Table is a private, unoccupied routing table in this namespace:
	// 1 to 4294967295 excluding the reserved tables 252 to 255.
	Table uint32
	// Priority is an unoccupied policy rule priority that precedes the main
	// routing table: 1 to 32765.
	Priority uint32
	// MarkBit is one packet and conntrack mark bit: a nonzero power of two.
	MarkBit uint32
}

// Validate checks the configuration without inspecting the host or calling
// either callback. StateDir may be empty until Open. Errors match ErrInvalid.
func (c Config) Validate() error {
	if c.AllowSource == nil {
		return fmt.Errorf("%w: a source authorization policy is required", ErrInvalid)
	}
	if len(c.DedicatedTCP) == 0 && len(c.DedicatedUDP) == 0 && c.Forwarded.Interface == "" {
		return fmt.Errorf("%w: endpoints are required", ErrInvalid)
	}
	return c.validateResources()
}

func reservedTable(id uint32) bool { return id >= 252 && id <= 255 }

func (c Config) validateResources() error {
	if c.CheckInterval < 0 {
		return fmt.Errorf("%w: negative check interval", ErrInvalid)
	}
	if c.StateDir != "" && !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("%w: state directory must be absolute", ErrInvalid)
	}
	if reservedTable(c.Table) || c.Priority >= mainPriority {
		return fmt.Errorf("%w: a private routing table and priority before main are required", ErrInvalid)
	}
	if c.MarkBit&(c.MarkBit-1) != 0 {
		return fmt.Errorf("%w: reserve exactly one mark bit", ErrInvalid)
	}
	if err := validateTargets(tcpProtocol, c.DedicatedTCP); err != nil {
		return err
	}
	if err := validateTargets(udpProtocol, c.DedicatedUDP); err != nil {
		return err
	}
	f := c.Forwarded
	if (f.Interface == "") != (len(f.TCP) == 0 && len(f.UDP) == 0) || f.Interface == "lo" || len(f.Interface) > 15 {
		return fmt.Errorf("%w: forwarded endpoints require a LAN interface", ErrInvalid)
	}
	// The interface is also used in quoted firewall expressions.
	for _, b := range f.Interface {
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '-', b == '_', b == '.':
		default:
			return fmt.Errorf("%w: invalid LAN interface", ErrInvalid)
		}
	}
	if err := validateTargets(tcpProtocol, f.TCP); err != nil {
		return err
	}
	if err := validateTargets(udpProtocol, f.UDP); err != nil {
		return err
	}
	for _, group := range []struct{ local, lan []netip.AddrPort }{{c.DedicatedTCP, f.TCP}, {c.DedicatedUDP, f.UDP}} {
		for _, ap := range group.lan {
			if ap.Addr().IsLoopback() || slices.Contains(group.local, ap) {
				return fmt.Errorf("%w: invalid forwarded endpoint %s", ErrInvalid, ap)
			}
		}
	}
	return nil
}

func validateTargets(protocol string, targets []netip.AddrPort) error {
	seen := make(map[netip.AddrPort]bool, len(targets))
	for _, a := range targets {
		if a.Addr().Is4In6() || a.Addr().Zone() != "" || a.Port() == 0 || !a.Addr().IsGlobalUnicast() && !a.Addr().IsLoopback() || seen[a] {
			return fmt.Errorf("%w: invalid or duplicate %s endpoint %s", ErrInvalid, protocol, a)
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
	udpTargets []netip.AddrPort
	udpMu      sync.RWMutex
	guarded    atomic.Bool
	cleanupErr error
	fault      error
	host       sourceHost
	cfg        Config
	scope      *lifecycle.Scope
	done       chan struct{}
	live       map[*sourceConn]struct{}
	pending    sync.WaitGroup
	doneOnce   sync.Once
	mu         sync.Mutex
	cleanupMu  sync.Mutex
	closed     bool
}

type sourceConn struct {
	net.Conn
	owner *Dialer
	udp   []netip.AddrPort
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

func (s *Dialer) finish() { s.doneOnce.Do(func() { close(s.done) }) }

// Done returns a channel that is closed once the dialer stops, after a
// runtime conflict or Close, and its host cleanup attempt has finished.
func (s *Dialer) Done() <-chan struct{} { return s.done }

// Err reports a stopped watcher or an explicitly closed return path.
func (s *Dialer) Err() error {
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

// Abort on revocation while reply routing is still in place. A
// graceful FIN would let a half-open backend continue sending.
func abort(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Close()
}

func (s *Dialer) stopLocked() {
	for c := range s.live {
		abort(c.Conn)
		delete(s.live, c)
	}
}

// DialContext binds only the authorized client source address. The kernel chooses
// the source port; forwarded sockets are bound to the LAN interface.
func (s *Dialer) DialContext(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.pending.Done()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := s.cfg.admit(source, s.cfg.DedicatedTCP, s.cfg.Forwarded.TCP, []netip.AddrPort{target}); err != nil {
		return nil, err
	}
	// Either caller cancellation or shutdown interrupts a pending dial.
	dctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.scope.Context(), cancel) //nolint:contextcheck // A pending dial is tied to both its caller and the lifetime of this reservation.
	defer func() { stop(); cancel() }()
	c, err := s.host.dial(dctx, source, target)
	if err != nil {
		return nil, err
	}
	tracked, err := s.track(c, nil)
	if err != nil {
		return nil, err
	}
	return tracked, nil
}

func (s *Dialer) begin() error {
	s.mu.Lock()
	if s.fault != nil || s.closed || s.host == nil {
		err := errors.Join(net.ErrClosed, s.fault)
		s.mu.Unlock()
		return err
	}
	s.pending.Add(1)
	s.mu.Unlock()
	return nil
}

func (s *Dialer) track(c net.Conn, udp []netip.AddrPort) (*sourceConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fault != nil || s.closed || s.host == nil {
		abort(c)
		return nil, errors.Join(net.ErrClosed, s.fault)
	}
	tracked := &sourceConn{Conn: c, owner: s, udp: udp}
	s.live[tracked] = struct{}{}
	return tracked, nil
}

func (c Config) admit(source netip.Addr, local, forwarded, targets []netip.AddrPort) ([]netip.Addr, error) {
	if len(targets) == 0 || !source.IsGlobalUnicast() || source.Zone() != "" || source.Is4In6() || !c.AllowSource(source) {
		return nil, ErrDenied
	}
	lan := slices.Contains(forwarded, targets[0])
	allowed := local
	if lan {
		if len(targets) != 1 {
			return nil, ErrDenied
		}
		allowed = forwarded
	}
	for _, target := range targets {
		if source.BitLen() != target.Addr().BitLen() || source == target.Addr() || !slices.Contains(allowed, target) {
			return nil, ErrDenied
		}
	}
	addrs, err := c.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("cannot verify source against local interfaces: %w", err)
	}
	for _, a := range addrs {
		if !a.IsValid() || a.Unmap().WithZone("") == source {
			return nil, fmt.Errorf("%w: cannot establish that the source address is nonlocal", ErrDenied)
		}
	}
	for _, target := range targets {
		if lan {
			if assigned(addrs, target.Addr()) {
				return nil, &CheckError{Reason: ErrTargetConflict, Object: target.String(), Err: ErrDenied}
			}
		} else if !assigned(addrs, target.Addr()) {
			return nil, &CheckError{Reason: ErrNotLocal, Object: target.String(), Err: ErrDenied}
		}
	}
	return addrs, nil
}

func assigned(addrs []netip.Addr, addr netip.Addr) bool {
	return slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap().WithZone("") == addr })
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
	err := s.closeHost(ctx)
	s.finish()
	return err
}

// Open completes host preflight and installation before it admits dials.
// The context bounds startup. The caller closes the dialer after stopping
// the service.
func Open(ctx context.Context, cfg Config) (*Dialer, error) { return open(ctx, cfg) }

// Recover releases interrupted routing and marking state in the original
// network namespace. It preserves the UDP guard. Use RemoveUDPGuard to
// retire it as well. A missing journal in an absolute directory succeeds
// on Linux. A relative path matches ErrInvalid. Other operating systems
// return an error matching errors.ErrUnsupported.
func Recover(ctx context.Context, stateDir string) error { return recoverState(ctx, stateDir) }
