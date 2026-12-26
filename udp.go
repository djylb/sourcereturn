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
//
// One Write is one datagram, which may be empty. A datagram larger than the
// buffer is cut and returned with io.ErrShortBuffer. An ICMP error, such as
// ECONNREFUSED, can show up at a later call and need not belong to the last
// write.
type UDPFlow interface {
	net.Conn
	net.PacketConn
}

// DialUDP binds the exact authorized visitor address and port for a flow.
// A second flow for the same pair fails with ErrPortInUse. The caller
// controls admission limits, deadlines and idle expiry.
//
// Different visitors may use the same port. Set deadlines and close idle
// flows: each one holds a file descriptor and socket buffers. A server may
// send first on an existing flow. Reopen flows after the addresses of the
// host changed.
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
//
// The guard is the table "inet sourcereturn_udp_guard", which drops
// datagrams from the dedicated ports that would leave through another
// interface than loopback. It survives Close and crashes, and the next Open
// takes it over. Tell a firewall manager to leave it alone: it is named in
// Resources.UDPGuardTable. Remove it after the backends stopped sending.
// Like Recover it also cleans up an interrupted run.
func RemoveUDPGuard(ctx context.Context, stateDir string) error {
	return removeUDPGuard(ctx, stateDir)
}
