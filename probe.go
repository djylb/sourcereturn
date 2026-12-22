package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
)

// Probe describes a safe, protocol-specific round trip. Exchange must
// send a challenge and validate its response before returning nil. UDP
// requires an unused, authorized source port. TCP ignores that port.
type Probe struct {
	Exchange        func(context.Context, net.Conn) error
	Protocol        string
	Visitor, Target netip.AddrPort
}

// ErrNoReply marks a failed proof of the return path. The caller decides
// whether to use its ordinary outbound address for a subsequent new flow.
const ErrNoReply ReasonError = "return_path_unverified"

type endpoint struct {
	protocol string
	target   netip.AddrPort
}

type proofConn struct {
	net.Conn
	wrote, received atomic.Bool
}

func (c *proofConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.wrote.Store(true)
	}
	return n, err
}
func (c *proofConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.wrote.Load() {
		c.received.Store(true)
	}
	return n, err
}

// CheckReturn uses the ordinary admission and data path. Supply a deadline.
// A failed check fences only this protocol and endpoint until a successful
// check. It never replays an application request or changes existing flows.
func (s *Dialer) CheckReturn(ctx context.Context, p Probe) error {
	end, ok := ctx.Deadline()
	if !ok || p.Exchange == nil || p.Protocol != tcpProtocol && p.Protocol != udpProtocol {
		return ErrInvalid
	}
	if err := s.begin(); err != nil {
		return err
	}
	defer s.pending.Done()
	s.targetsMu.RLock()
	defer s.targetsMu.RUnlock()
	if lan, _ := s.cfg.lan(p.Protocol, p.Target); lan == "" {
		return ErrDenied
	}
	key := endpoint{p.Protocol, p.Target}
	var c net.Conn
	var err error
	if p.Protocol == tcpProtocol {
		c, err = s.dialTCP(ctx, p.Visitor.Addr(), p.Target, true)
	} else {
		c, err = s.dialUDP(ctx, p.Visitor, []netip.AddrPort{p.Target}, true)
	}
	if err == nil {
		proof := &proofConn{Conn: c}
		if err = c.SetDeadline(end); err == nil {
			err = p.Exchange(ctx, proof)
		}
		if err == nil && !proof.received.Load() {
			err = ErrNoReply
		}
		err = errors.Join(err, c.Close())
	}
	if errors.Is(err, ErrDenied) || errors.Is(err, ErrPortInUse) || errors.Is(err, context.Canceled) {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.failed, key)
		return nil
	}
	if s.failed == nil {
		s.failed = make(map[endpoint]bool)
	}
	s.failed[key] = true
	return &CheckError{Reason: ErrNoReply, Object: fmt.Sprintf("%s %s", p.Protocol, p.Target), Err: err}
}

func (s *Dialer) failedCheck(proto string, target netip.AddrPort) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed[endpoint{proto, target}]
}
