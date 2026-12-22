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

// UDPFlow is a datagram socket. A forwarded flow is limited to one target. Write uses the first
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
	a, dctx, err := s.startAttempt(ctx, udpProtocol, targets, false)
	if err != nil {
		return nil, err
	}
	defer s.endAttempt(a)
	return s.dialUDP(dctx, visitor, a)
}
func (s *Dialer) dialUDP(ctx context.Context, visitor netip.AddrPort, a *attempt) (UDPFlow, error) {
	if visitor.Port() == 0 {
		return nil, ErrDenied
	}
	_, forwarded := a.cfg.lan(udpProtocol, a.target)
	addrs, err := a.cfg.admit(visitor.Addr(), a.cfg.DedicatedUDP, forwarded, a.targets)
	if err != nil {
		return nil, err
	}
	return s.openUDP(ctx, visitor, a, addrs)
}

// RemoveUDPGuard removes the retained UDP protection after shutdown.
// Call it in the original namespace when disabling or uninstalling.
// A live owner or an unverified table prevents removal.
func RemoveUDPGuard(ctx context.Context, stateDir string) error {
	return removeUDPGuard(ctx, stateDir)
}
