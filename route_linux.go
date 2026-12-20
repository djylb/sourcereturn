//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// RTM_GETROUTE with RTM_F_FIB_MATCH, equivalent to ip route get fibmatch.
// Each check owns its socket, so concurrent dials cannot consume one
// another's replies. The kernel processes these non-dump lookups inline.
func checkRoutes(ctx context.Context, source netip.Addr, target netip.AddrPort, protocol string, r Resources) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return diagnostic("NETLINK_ROUTE", err)
	}
	defer func() { _ = syscall.Close(fd) }()
	for _, mark := range []uint32{0, r.MarkBit} {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = lookupRoute(fd, source, target.Addr(), protocol, mark, r.Table); err != nil {
			return &CheckError{Reason: ErrNoRoute, Object: fmt.Sprintf("%s from %s to %s mark %#x", protocol, target, source, mark), Err: errors.Join(ErrConflict, err)}
		}
		if r.MarkBit == 0 {
			break
		}
	}
	return nil
}

const (
	scalarSize   = 4
	fibMatch     = 0x2000
	lookupTable  = 0x1000
	routeMark    = 16
	routeIPProto = 27
)

func routeRequest(dst, src netip.Addr, protocol string, mark uint32) []byte {
	const header = syscall.NLMSG_HDRLEN
	// Two address attributes and two aligned scalar attributes.
	const attrCount = 4
	const v4size = header + syscall.SizeofRtMsg + attrCount*(syscall.SizeofRtAttr+net.IPv4len)
	const v6size = v4size + 2*(net.IPv6len-net.IPv4len)
	const v4bits, v6bits = 32, 128
	b := make([]byte, header+syscall.SizeofRtMsg, v6size)
	order := binary.NativeEndian
	order.PutUint16(b[4:], syscall.RTM_GETROUTE)
	order.PutUint16(b[6:], syscall.NLM_F_REQUEST)
	order.PutUint32(b[8:], 1)
	addrLen := uint16(net.IPv4len)
	b[header] = syscall.AF_INET
	order.PutUint32(b, v4size)
	b[header+1], b[header+2] = v4bits, v4bits
	if dst.Is6() {
		addrLen = net.IPv6len
		b[header] = syscall.AF_INET6
		order.PutUint32(b, v6size)
		b[header+1], b[header+2] = v6bits, v6bits
	}
	order.PutUint32(b[header+8:], fibMatch|lookupTable)
	attr := func(kind, size uint16, v []byte) {
		b = order.AppendUint16(b, syscall.SizeofRtAttr+size)
		b = order.AppendUint16(b, kind)
		b = append(b, v...)
		for len(b)%syscall.RTA_ALIGNTO != 0 {
			b = append(b, 0)
		}
	}
	attr(syscall.RTA_DST, addrLen, dst.AsSlice())
	attr(syscall.RTA_SRC, addrLen, src.AsSlice())
	attr(routeMark, scalarSize, order.AppendUint32(nil, mark))
	proto := byte(syscall.IPPROTO_TCP)
	if protocol == udpProtocol {
		proto = syscall.IPPROTO_UDP
	}
	attr(routeIPProto, 1, []byte{proto})
	return b
}

func lookupRoute(fd int, dst, src netip.Addr, protocol string, mark, table uint32) error {
	req := routeRequest(dst, src, protocol, mark)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	var buf [8192]byte
	n, from, err := syscall.Recvfrom(fd, buf[:], syscall.MSG_TRUNC)
	if err != nil {
		return err
	}
	sender, ok := from.(*syscall.SockaddrNetlink)
	if !ok || sender.Pid != 0 || n > len(buf) {
		return syscall.EPROTO
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil || len(msgs) != 1 || msgs[0].Header.Seq != 1 || int(msgs[0].Header.Len) != n || msgs[0].Header.Flags&syscall.NLM_F_MULTI != 0 {
		return syscall.EPROTO
	}
	m := msgs[0]
	if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
		return syscall.Errno(-binary.NativeEndian.Uint32(m.Data))
	}
	if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < syscall.SizeofRtMsg || m.Data[0] != req[syscall.NLMSG_HDRLEN] {
		return syscall.EPROTO
	}
	if mark == 0 {
		if m.Data[7] != syscall.RTN_UNICAST {
			return syscall.ENETUNREACH
		}
		return nil
	}
	return localRoute(m, table)
}

func localRoute(m syscall.NetlinkMessage, table uint32) error {
	if m.Data[7] != syscall.RTN_LOCAL {
		return syscall.ENETUNREACH
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return err
	}
	got := uint32(m.Data[4])
	var index uint32
	for _, a := range attrs {
		if len(a.Value) != scalarSize {
			continue
		}
		switch a.Attr.Type {
		case syscall.RTA_TABLE:
			got = binary.NativeEndian.Uint32(a.Value)
		case syscall.RTA_OIF:
			index = binary.NativeEndian.Uint32(a.Value)
		}
	}
	if got != table || index == 0 {
		return syscall.ENETUNREACH
	}
	dev, err := net.InterfaceByIndex(int(index))
	if err != nil {
		return err
	}
	if dev.Name != "lo" || dev.Flags&net.FlagLoopback == 0 {
		return syscall.ENETUNREACH
	}
	return nil
}
