// Package sourcereturn dials local and directly connected TCP and UDP backends using an
// authorized client source address as the connection's peer address.
//
// Only Linux is supported. On other operating systems Open and Recover
// return an error that matches errors.ErrUnsupported.
//
// Errors match ErrInvalid for invalid configuration or unreadable host and
// journal state, ErrConflict for ownership conflicts, ErrDenied for failed
// admission checks, ErrTemporary during an admission pause and net.ErrClosed
// for a closed dialer.
package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/sourcereturn/netown"
)

const (
	legacySuffix   = "-legacy"
	compatSuffix   = "-nft"
	defaultSuffix  = "default"
	tcpProtocol    = "tcp"
	udpProtocol    = "udp"
	returnJournal  = "sourcereturn.gob"
	cleanupTimeout = 30 * time.Second
)

// sharedError has the text of this package and also matches the error of
// package netown that it stands for.
type sharedError struct {
	base error
	text string
}

func (e *sharedError) Error() string { return e.text }
func (e *sharedError) Unwrap() error { return e.base }

// ErrInvalid indicates an invalid configuration or unreadable host or journal state.
var ErrInvalid error = &sharedError{netown.ErrInvalid, "sourcereturn: invalid"}

// ErrConflict indicates that the host cannot establish exclusive ownership
// of a reserved resource, or that the observed host state changed.
var ErrConflict error = &sharedError{netown.ErrConflict, "sourcereturn: reservation conflict"}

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
	Forwarded []Forwarded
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
	// The monitor checks at least once a minute. LAN leases renew independently.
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
	// LANMark is the separate socket mark for a mixed local and LAN plan.
	// Zero selects a free bit automatically.
	LANMark uint32
	// Firewall selects the LAN writer. Empty detects the active backend.
	// Use "default", "-legacy" or "-nft" to pin the corresponding xtables tools.
	Firewall string
}

// Validate checks the configuration without inspecting the host or calling
// either callback. StateDir may be empty until Open. Errors match ErrInvalid.
func (c Config) Validate() error {
	if c.AllowSource == nil {
		return fmt.Errorf("%w: AllowSource is required", ErrInvalid)
	}
	if len(c.DedicatedTCP) == 0 && len(c.DedicatedUDP) == 0 && len(c.Forwarded) == 0 {
		return fmt.Errorf("%w: endpoints are required", ErrInvalid)
	}
	if c.LANMark != 0 && (c.lanOnly() || len(c.Forwarded) == 0) {
		return fmt.Errorf("%w: LANMark requires both local and LAN endpoints", ErrInvalid)
	}
	return c.validateResources()
}

func (c Config) validateResources() error {
	if c.Firewall != "" && (!c.lanOnly() || c.Firewall != legacySuffix && c.Firewall != compatSuffix && c.Firewall != defaultSuffix) {
		return fmt.Errorf("%w: Firewall must select a supported LAN backend", ErrInvalid)
	}
	if c.CheckInterval < 0 {
		return fmt.Errorf("%w: CheckInterval must be nonnegative", ErrInvalid)
	}
	if c.StateDir != "" && !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("%w: StateDir must be absolute", ErrInvalid)
	}
	if netown.ReservedTable(c.Table) {
		return fmt.Errorf("%w: Table must be private", ErrInvalid)
	}
	if c.Priority >= netown.MainPriority {
		return fmt.Errorf("%w: Priority must precede main", ErrInvalid)
	}
	if c.MarkBit&(c.MarkBit-1) != 0 {
		return fmt.Errorf("%w: MarkBit must be a single bit", ErrInvalid)
	}
	if c.LANMark&(c.LANMark-1) != 0 || c.LANMark&c.MarkBit != 0 {
		return fmt.Errorf("%w: LANMark must be a single bit distinct from MarkBit", ErrInvalid)
	}
	return c.validateLists()
}

func (c Config) validateLists() error {
	tcp, udp := slices.Clone(c.DedicatedTCP), slices.Clone(c.DedicatedUDP)
	seen := make(map[string]bool)
	for _, f := range c.Forwarded {
		if seen[f.Interface] || f.Interface == "" || len(f.TCP)+len(f.UDP) == 0 || f.Interface == "lo" || len(f.Interface) > 15 {
			return fmt.Errorf("%w: invalid or duplicate LAN", ErrInvalid)
		}
		seen[f.Interface] = true
		for _, b := range f.Interface {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.", b) {
				return fmt.Errorf("%w: invalid LAN interface", ErrInvalid)
			}
		}
		for _, group := range [][]netip.AddrPort{f.TCP, f.UDP} {
			for _, ap := range group {
				if ap.Addr().IsLoopback() {
					return fmt.Errorf("%w: forwarded loopback", ErrInvalid)
				}
			}
		}
		tcp = append(tcp, f.TCP...)
		udp = append(udp, f.UDP...)
	}
	return errors.Join(validateTargets(tcpProtocol, tcp), validateTargets(udpProtocol, udp))
}

func (c Config) lanOnly() bool {
	return len(c.Forwarded) > 0 && len(c.DedicatedTCP) == 0 && len(c.DedicatedUDP) == 0
}

func (c Config) lan(proto string, target netip.AddrPort) (string, []netip.AddrPort) {
	for _, f := range c.Forwarded {
		list := f.TCP
		if proto == udpProtocol {
			list = f.UDP
		}
		if slices.Contains(list, target) {
			return f.Interface, list
		}
	}
	return "", nil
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
	// inspectLive restores missing owned objects and rejects foreign conflicts.
	inspectLive(ctx context.Context, repair bool, now time.Time, active Targets) (bool, error)
	close(ctx context.Context) error
	dial(ctx context.Context, source netip.Addr, target netip.AddrPort, lan string) (net.Conn, error)
}

// Dialer owns the host claim, reverse routing and all dial sockets. Its methods
// are safe for concurrent use. Use Open to obtain a live dialer and keep its pointer.
type Dialer struct {
	dialerPlatform
	failed     map[endpoint]bool
	generation uint64
	attempts   map[*attempt]struct{}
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

type retireFlow func(*flowBatch) error

type sourceConn struct {
	net.Conn
	owner      *Dialer
	endpoint   endpoint
	lan        string
	udp        []netip.AddrPort
	retire     retireFlow
	socketOnce sync.Once
	once       sync.Once
	err        error
}

func (c *sourceConn) Close() error { return c.closeInto(nil) }
func (c *sourceConn) closeSocket() {
	c.socketOnce.Do(func() { c.err = c.Conn.Close() })
}

func (c *sourceConn) closeInto(batch *flowBatch) error {
	c.closeSocket()
	c.once.Do(func() {
		if c.retire != nil {
			c.err = errors.Join(c.err, c.retire(batch))
		}
		c.owner.mu.Lock()
		delete(c.owner.live, c)
		c.owner.mu.Unlock()
	})
	return c.err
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

// PauseErr reports a temporary admission pause and its cause. It returns
// nil after recovery or shutdown. Use Err for a terminal failure.
func (s *Dialer) PauseErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.fault != nil {
		return nil
	}
	return s.pauseLocked()
}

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
	clear(s.failed)
	for a := range s.attempts {
		a.cancel()
	}
	for c := range s.live {
		abort(c.Conn)
		delete(s.live, c)
	}
}

// DialContext binds only the authorized client source address. The kernel chooses
// the source port; forwarded sockets are bound to the LAN interface.
func (s *Dialer) DialContext(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	a, dctx, err := s.startAttempt(ctx, tcpProtocol, []netip.AddrPort{target}, false)
	if err != nil {
		return nil, err
	}
	defer s.endAttempt(a)
	return s.dialTCP(dctx, source, a)
}

func (s *Dialer) dialTCP(ctx context.Context, source netip.Addr, a *attempt) (net.Conn, error) {
	_, forwarded := a.cfg.lan(tcpProtocol, a.target)
	if _, err := a.cfg.admit(source, a.cfg.DedicatedTCP, forwarded, a.targets); err != nil {
		return nil, err
	}
	c, err := s.host.dial(ctx, source, a.target, a.lan)
	if err != nil {
		return nil, err
	}
	tracked, err := s.trackLAN(ctx, c, a)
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

type flowRegistry interface {
	remember(ctx context.Context, conn net.Conn, proto string, target netip.AddrPort) (retireFlow, error)
}

func (s *Dialer) trackLAN(ctx context.Context, c net.Conn, a *attempt) (*sourceConn, error) {
	tracked := &sourceConn{Conn: c, owner: s, endpoint: a.endpoint, lan: a.lan}
	if a.protocol == udpProtocol {
		tracked.udp = a.targets
	}
	if a.lan != "" {
		registry, ok := s.host.(flowRegistry)
		if !ok {
			abort(c)
			return nil, errors.ErrUnsupported
		}
		retire, err := registry.remember(ctx, c, a.protocol, a.target)
		if err != nil {
			abort(c)
			return nil, err
		}
		tracked.retire = retire
	}
	s.mu.Lock()
	err := s.validateAttempt(ctx, a)
	if err == nil {
		s.live[tracked] = struct{}{}
	}
	s.mu.Unlock()
	if err != nil {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		return nil, errors.Join(err, tracked.Close())
	}
	return tracked, nil
}
