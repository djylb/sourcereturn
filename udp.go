package sourcereturn

import (
	"context"
	"net"
	"net/netip"
)

const (
	ipv4Name  = "ipv4"
	ipv6Name  = "ipv6"
	guardName = "sourcereturn_udp_guard"
	guardHook = "type filter hook postrouting priority 0; policy accept;"
)

// UDPFlow is a datagram socket. A forwarded flow is connected to one target. Write uses the first
// authorized target. WriteTo accepts only authorized targets. ReadFrom
// reports the actual address and port used by the backend.
type UDPFlow interface {
	net.Conn
	net.PacketConn
}

// DialUDP binds the exact authorized visitor address and port for a flow.
// A second flow for the same pair fails with ErrPortInUse. The caller
// controls admission limits, deadlines and idle expiry.
func (s *Dialer) DialUDP(ctx context.Context, visitor netip.AddrPort, targets ...netip.AddrPort) (UDPFlow, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.pending.Done()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if visitor.Port() == 0 {
		return nil, ErrDenied
	}
	s.udpMu.RLock()
	defer s.udpMu.RUnlock()
	addrs, err := s.cfg.admit(visitor.Addr(), s.udpTargets, s.cfg.Forwarded.UDP, targets)
	if err != nil {
		return nil, err
	}
	return s.openUDP(ctx, visitor, targets, addrs)
}

// SetUDP replaces the dedicated local UDP endpoints on a live dialer. It
// closes flows that use a removed endpoint. An empty list revokes all
// UDP flows. Previously protected ports remain guarded against late replies.
func (s *Dialer) SetUDP(ctx context.Context, targets []netip.AddrPort) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.pending.Done()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateTargets(udpProtocol, targets); err != nil {
		return err
	}
	s.udpMu.Lock()
	defer s.udpMu.Unlock()
	return s.setUDP(ctx, targets)
}

// RemoveUDPGuard removes the retained UDP protection after shutdown.
// Call it in the original namespace when disabling or uninstalling.
// A live owner or an unverified table prevents removal.
func RemoveUDPGuard(ctx context.Context, stateDir string) error {
	return removeUDPGuard(ctx, stateDir)
}
