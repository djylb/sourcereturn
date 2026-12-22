//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"syscall"
)

type udpFlow struct {
	*sourceConn
	socket   *net.UDPConn
	local    []netip.Addr
	loopback int
}

func configureUDP(fd int, v6 bool, bit uint32, lan string) error {
	if err := configureSocket(fd, v6, bit, lan); err != nil {
		return err
	}
	level, info, recvErr := syscall.IPPROTO_IP, syscall.IP_PKTINFO, syscall.IP_RECVERR
	if v6 {
		level, info, recvErr = syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, syscall.IPV6_RECVERR
	}
	if err := syscall.SetsockoptInt(fd, level, info, 1); err != nil {
		return err
	}
	return syscall.SetsockoptInt(fd, level, recvErr, 1)
}

func (s *Dialer) openUDP(ctx context.Context, visitor netip.AddrPort, targets []netip.AddrPort, addrs []netip.Addr) (UDPFlow, error) {
	lan := ""
	if slices.Contains(s.cfg.Forwarded.UDP, targets[0]) {
		lan = s.cfg.Forwarded.Interface
	}
	for _, target := range targets {
		if err := checkPath(ctx, visitor.Addr(), target, udpProtocol, s.Resources(), lan); err != nil {
			return nil, err
		}
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return nil, err
	}
	v6 := visitor.Addr().Is6()
	network := "udp4"
	if v6 {
		network = "udp6"
	}
	control := func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		e := raw.Control(func(fd uintptr) { sockErr = configureUDP(int(fd), v6, s.cfg.MarkBit, lan) })
		return errors.Join(e, sockErr)
	}
	var pc io.Closer
	if lan != "" {
		d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(visitor), Control: control}
		pc, err = d.DialContext(ctx, network, targets[0].String())
	} else {
		lc := net.ListenConfig{Control: control}
		pc, err = lc.ListenPacket(ctx, network, visitor.String())
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, &CheckError{Reason: ErrPortInUse, Object: visitor.String(), Err: errors.Join(ErrConflict, err)}
	}
	if err != nil {
		return nil, diagnostic("transparent UDP bind", err)
	}
	socket, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, ErrInvalid
	}
	tracked, err := s.track(socket, slices.Clone(targets))
	if err != nil {
		return nil, err
	}
	if lan != "" {
		return &udpFlow{sourceConn: tracked, socket: socket}, nil
	}
	return &udpFlow{sourceConn: tracked, socket: socket, local: slices.Clone(addrs), loopback: lo.Index}, nil
}

func (f *udpFlow) RemoteAddr() net.Addr        { return net.UDPAddrFromAddrPort(f.udp[0]) }
func (f *udpFlow) Write(b []byte) (int, error) { return f.send(b, f.udp[0]) }
func (f *udpFlow) WriteTo(b []byte, addr net.Addr) (int, error) {
	dst, ok := addr.(*net.UDPAddr)
	if !ok || dst == nil || !slices.Contains(f.udp, dst.AddrPort()) {
		return 0, ErrDenied
	}
	return f.send(b, dst.AddrPort())
}
func (f *udpFlow) send(b []byte, ap netip.AddrPort) (int, error) {
	var n int
	var err error
	if f.loopback == 0 {
		n, err = f.socket.Write(b)
	} else {
		n, err = f.socket.WriteToUDPAddrPort(b, ap)
	}
	if err != nil {
		f.drainError()
	}
	return n, err
}
func (f *udpFlow) Read(b []byte) (int, error) {
	n, _, err := f.receive(b)
	return n, err
}
func (f *udpFlow) ReadFrom(b []byte) (int, net.Addr, error) {
	n, src, err := f.receive(b)
	if !src.IsValid() {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(src), err
}

// A wildcard listener may reply from another local address. Check
// ingress as well as the source and the flow's allowed backend ports.
func (f *udpFlow) receive(b []byte) (int, netip.AddrPort, error) {
	var oob [128]byte
	for {
		n, m, flags, src, err := f.socket.ReadMsgUDPAddrPort(b, oob[:])
		if err != nil {
			f.drainError()
			return 0, netip.AddrPort{}, err
		}
		if f.loopback == 0 {
			if src != f.udp[0] {
				continue
			}
		} else if flags&syscall.MSG_CTRUNC != 0 || !f.fromLoopback(oob[:m]) || !assigned(f.local, src.Addr()) || !slices.ContainsFunc(f.udp, func(ap netip.AddrPort) bool { return ap.Port() == src.Port() }) {
			continue
		}
		if flags&syscall.MSG_TRUNC != 0 {
			return n, src, io.ErrShortBuffer
		}
		return n, src, nil
	}
}

func (f *udpFlow) fromLoopback(oob []byte) bool {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	for _, msg := range messages {
		switch {
		case msg.Header.Level == syscall.IPPROTO_IP && msg.Header.Type == syscall.IP_PKTINFO && len(msg.Data) == syscall.SizeofInet4Pktinfo:
			return int(binary.NativeEndian.Uint32(msg.Data)) == f.loopback
		case msg.Header.Level == syscall.IPPROTO_IPV6 && msg.Header.Type == syscall.IPV6_PKTINFO && len(msg.Data) == syscall.SizeofInet6Pktinfo:
			return int(binary.NativeEndian.Uint32(msg.Data[net.IPv6len:])) == f.loopback
		}
	}
	return false
}

// Linux reports asynchronous ICMP errors even on an unconnected
// socket with RECVERR. Consume the corresponding queued error so
// it cannot keep the poller awake after we return the socket error.
func (f *udpFlow) drainError() {
	raw, err := f.socket.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_, _, _, _, _ = syscall.Recvmsg(int(fd), nil, nil, syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
	})
}

func (s *Dialer) setUDP(ctx context.Context, targets []netip.AddrPort) error {
	h, ok := s.host.(*linuxSourceHost)
	if !ok {
		return errors.ErrUnsupported
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state.Next != nil {
		return ErrCleanupRequired
	}
	if len(targets) == 0 && len(s.udpTargets) == 0 {
		return nil
	}
	err := h.replaceUDP(ctx, slices.Clone(targets))
	if err != nil && h.state.Next == nil {
		return err
	}
	// A failed readback fences UDP until the monitor withdraws the plan.
	s.udpTargets = h.state.Config.DedicatedUDP
	if err != nil {
		s.udpTargets = nil
	}
	s.guarded.Store(h.state.Guard.Token != "")
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.live {
		for _, target := range c.udp {
			if !slices.Contains(s.udpTargets, target) && !slices.Contains(s.cfg.Forwarded.UDP, target) {
				abort(c.Conn)
				delete(s.live, c)
				break
			}
		}
	}
	return err
}

func (h *linuxSourceHost) replaceUDP(ctx context.Context, targets []netip.AddrPort) error {
	c := h.state.Config
	c.DedicatedUDP = targets
	if err := c.validateResources(); err != nil {
		return err
	}
	plan := ipSourceObjects{cfg: c, token: h.state.Token}
	now, err := plan.inspect(ctx)
	if err != nil {
		return err
	}
	if now.conflict != nil {
		return now.conflict
	}
	if err = h.checkConfig(ctx, c, true, now.used); err != nil {
		return err
	}
	if now.guard != "" && now.guard != h.state.Guard.Snapshot {
		return guardConflict()
	}
	for i, route := range []int{returnRoute, returnRoute6} {
		h.state.Routed[i] = h.state.wants(route+1) || c.wants(route+1)
	}
	if _, err = h.installObserved(ctx, now); err != nil {
		return err
	}
	now = sourceInspection{}
	if err = plan.inspectNFT(ctx, &now); err != nil {
		return err
	}
	if now.conflict != nil {
		return now.conflict
	}
	g := udpGuard{Token: newToken(), Ports: udpPorts(h.state.Guard.Ports, targets)}
	return h.updateNFT(ctx, now, &udpChange{Guard: g, Targets: targets, Live: true})
}
