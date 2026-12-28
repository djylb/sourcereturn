package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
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
// A response timeout after a write or an explicit ErrNoReply from Exchange
// fences only this protocol and endpoint until a successful
// check. It never replays an application request or changes existing flows.
//
// An open socket or a route proves nothing about the way back, so run it
// before sending real data to a new LAN endpoint and from time to time. It
// works for LAN endpoints only.
func (s *Dialer) CheckReturn(ctx context.Context, p Probe) error {
	end, ok := ctx.Deadline()
	if !ok || p.Exchange == nil || p.Protocol != tcpProtocol && p.Protocol != udpProtocol {
		return ErrInvalid
	}
	a, dctx, err := s.startAttempt(ctx, p.Protocol, []netip.AddrPort{p.Target}, true)
	if err != nil {
		return err
	}
	defer s.endAttempt(a)
	var c net.Conn
	if p.Protocol == tcpProtocol {
		c, err = s.dialTCP(dctx, p.Visitor.Addr(), a)
	} else {
		c, err = s.dialUDP(dctx, p.Visitor, a)
	}
	if err != nil {
		return err
	}
	err = p.exchange(dctx, c, end)
	if err != nil && !errors.Is(err, ErrNoReply) {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || errors.Is(dctx.Err(), context.Canceled) || !a.allowed(s.cfg.targets()) {
		return errors.Join(ErrDenied, err)
	}
	if err == nil {
		delete(s.failed, a.endpoint)
		return nil
	}
	if s.failed == nil {
		s.failed = make(map[endpoint]bool)
	}
	s.failed[a.endpoint] = true
	return &CheckError{Reason: ErrNoReply, Object: fmt.Sprintf("%s %s", p.Protocol, p.Target), Err: err}
}

func (p Probe) exchange(ctx context.Context, c net.Conn, end time.Time) error {
	if err := c.SetDeadline(end); err != nil {
		return errors.Join(err, c.Close())
	}
	proof := &proofConn{Conn: c}
	// Interrupt blocked I/O on early cancellation. A deadline expiry
	// after sending remains evidence of a missing reply.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(0, 0)) })
	err := p.Exchange(ctx, proof)
	if !stop() && errors.Is(ctx.Err(), context.Canceled) {
		return errors.Join(ctx.Err(), c.Close())
	}
	if closeErr := c.Close(); closeErr != nil {
		return errors.Join(closeErr, err)
	}
	if err == nil && !proof.wrote.Load() {
		return ErrInvalid
	}
	if err == nil && !proof.received.Load() {
		return ErrNoReply
	}
	var ne net.Error
	if proof.wrote.Load() && !proof.received.Load() && errors.As(err, &ne) && ne.Timeout() {
		return errors.Join(ErrNoReply, err)
	}
	return err
}
