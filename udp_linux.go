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
	lan, _ := s.cfg.lan(udpProtocol, targets[0])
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
		e := raw.Control(func(fd uintptr) { sockErr = configureUDP(int(fd), v6, s.cfg.resources().socketMark(lan), lan) })
		return errors.Join(e, sockErr)
	}
	// A connected socket can capture a destination-translated reply in
	// early demultiplexing before the forwarding hook. Keep the binding
	// unconnected and check the exact peer on every receive.
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(ctx, network, visitor.String())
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
	tracked, err := s.trackLAN(ctx, socket, slices.Clone(targets), lan, udpProtocol, targets[0])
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
	n, err := f.socket.WriteToUDPAddrPort(b, ap)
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

func (s *Dialer) setTargets(ctx context.Context, t Targets) error {
	h, ok := s.host.(*linuxSourceHost)
	if !ok {
		return errors.ErrUnsupported
	}
	t.Forwarded = cloneLAN(t.Forwarded)
	t.DedicatedTCP = slices.Clone(t.DedicatedTCP)
	t.DedicatedUDP = slices.Clone(t.DedicatedUDP)
	h.mu.Lock()
	err := h.authorizeTargets(ctx, t)
	pending := h.state.Next != nil
	s.guarded.Store(h.state.Guard.Token != "")
	h.mu.Unlock()
	if pending {
		return errors.Join(err, s.applyTargets(Targets{}))
	}
	if err != nil {
		return err
	}
	return s.applyTargets(t)
}

func (h *linuxSourceHost) authorizeTargets(ctx context.Context, t Targets) error {
	if h.state.Next != nil {
		return ErrCleanupRequired
	}
	c := h.state.Config
	requested := Config{Forwarded: t.Forwarded, DedicatedTCP: t.DedicatedTCP, DedicatedUDP: t.DedicatedUDP}
	if err := requested.validateResources(); err != nil {
		return err
	}
	for _, g := range requested.groups() {
		if !g.lan && g.protocol == udpProtocol {
			continue
		}
		for _, ap := range g.targets {
			if !c.targets().allows(g.protocol, ap, g.device) {
				return ErrDenied
			}
		}
	}
	if slices.Equal(t.DedicatedUDP, c.DedicatedUDP) {
		return nil
	}
	return h.replaceUDP(ctx, t.DedicatedUDP)
}

func (h *linuxSourceHost) replaceUDP(ctx context.Context, targets []netip.AddrPort) error {
	c := h.state.Config
	if len(targets) > 0 && c.lanOnly() && c.LANMark == 0 {
		return ErrDenied
	}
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

func (c Config) targets() Targets { return Targets{c.DedicatedTCP, c.DedicatedUDP, c.Forwarded} }

func (t Targets) allows(proto string, target netip.AddrPort, lan string) bool {
	if lan != "" {
		device, _ := (Config{Forwarded: t.Forwarded}).lan(proto, target)
		return device == lan
	}
	if proto == udpProtocol {
		return slices.Contains(t.DedicatedUDP, target)
	}
	return slices.Contains(t.DedicatedTCP, target)
}

func (s *Dialer) applyTargets(t Targets) error {
	s.cfg.DedicatedTCP, s.cfg.DedicatedUDP, s.cfg.Forwarded = t.DedicatedTCP, t.DedicatedUDP, t.Forwarded
	s.mu.Lock()
	var removed []*sourceConn
	for c := range s.live {
		if !t.allows(c.endpoint.protocol, c.endpoint.target, c.lan) || slices.ContainsFunc(c.udp, func(ap netip.AddrPort) bool { return !t.allows(udpProtocol, ap, c.lan) }) {
			removed = append(removed, c)
			delete(s.live, c)
		}
	}
	s.mu.Unlock()
	var errs []error
	for _, c := range removed {
		if tcp, ok := c.Conn.(interface{ SetLinger(seconds int) error }); ok {
			_ = tcp.SetLinger(0)
		}
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
