//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"syscall"

	"github.com/djylb/sourcereturn/netown"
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
		return netown.Diagnostic("NETLINK_ROUTE", err)
	}
	defer func() { _ = syscall.Close(fd) }()
	for _, mark := range []uint32{0, r.MarkBit} {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = lookupRoute(fd, source, target.Addr(), protocol, mark, r.Table, 0); err != nil {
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
	routeVia     = 18 // RTA_VIA is absent from the frozen syscall package.
	routeMark    = 16
	routeIPProto = 27
)

func routeRequest(dst, src netip.Addr, protocol string, mark uint32, iif uint32) []byte {
	const header = syscall.NLMSG_HDRLEN
	// Two address attributes and up to three aligned scalar attributes.
	const attrCount = 5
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
	b[header+1], b[header+2] = v4bits, v4bits
	if dst.Is6() {
		addrLen = net.IPv6len
		b[header] = syscall.AF_INET6
		b[header+1], b[header+2] = v6bits, v6bits
	}
	order.PutUint32(b[header+8:], fibMatch|lookupTable)
	length := uint32(header + syscall.SizeofRtMsg)
	attr := func(kind, size uint16, v []byte) {
		length += syscall.SizeofRtAttr + uint32(size)
		b = order.AppendUint16(b, syscall.SizeofRtAttr+size)
		b = order.AppendUint16(b, kind)
		b = append(b, v...)
		for len(b)%syscall.RTA_ALIGNTO != 0 {
			length++
			b = append(b, 0)
		}
	}
	attr(syscall.RTA_DST, addrLen, dst.AsSlice())
	if src.IsValid() {
		attr(syscall.RTA_SRC, addrLen, src.AsSlice())
	} else {
		b[header+2] = 0
	}
	if iif != 0 && mark != 0 {
		attr(syscall.RTA_IIF, scalarSize, order.AppendUint32(nil, iif))
	}
	attr(routeMark, scalarSize, order.AppendUint32(nil, mark))
	proto := byte(syscall.IPPROTO_TCP)
	if protocol == udpProtocol {
		proto = syscall.IPPROTO_UDP
	}
	attr(routeIPProto, 1, []byte{proto})
	order.PutUint32(b, length)
	return b
}

func lookupRoute(fd int, dst, src netip.Addr, protocol string, mark, table uint32, iif uint32) error {
	req := routeRequest(dst, src, protocol, mark, iif)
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
	if mark != 0 {
		return localRoute(m, table)
	}
	if m.Data[7] != syscall.RTN_UNICAST {
		return syscall.ENETUNREACH
	}
	if iif != 0 {
		return directRoute(m, iif)
	}
	return nil
}

// A policy-selected tunnel or a next hop must not pass the LAN check.
// Include the selected kernel objects in the caller's diagnostic.
func directRoute(m syscall.NetlinkMessage, index uint32) error {
	route, err := routeInfo(m)
	if err != nil {
		return err
	}
	if route.indirect || route.index != index {
		name := fmt.Sprintf("ifindex %d", route.index)
		if dev, e := net.InterfaceByIndex(int(route.index)); e == nil {
			name = dev.Name
		}
		return fmt.Errorf("table %d dev %s is not directly attached to the selected LAN: %w", route.table, name, syscall.ENETUNREACH)
	}
	return nil
}

type routeSelection struct {
	table, index uint32
	indirect     bool
}

func routeInfo(m syscall.NetlinkMessage) (routeSelection, error) {
	attrs, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return routeSelection{}, err
	}
	r := routeSelection{table: uint32(m.Data[4])}
	for _, a := range attrs {
		switch a.Attr.Type {
		case syscall.RTA_GATEWAY, routeVia, syscall.RTA_MULTIPATH:
			r.indirect = true
		case syscall.RTA_TABLE, syscall.RTA_OIF:
			if len(a.Value) != scalarSize {
				return routeSelection{}, syscall.EPROTO
			}
			value := binary.NativeEndian.Uint32(a.Value)
			if a.Attr.Type == syscall.RTA_TABLE {
				r.table = value
			} else {
				r.index = value
			}
		}
	}
	return r, nil
}

func localRoute(m syscall.NetlinkMessage, table uint32) error {
	if m.Data[7] != syscall.RTN_LOCAL {
		return syscall.ENETUNREACH
	}
	route, err := routeInfo(m)
	if err != nil {
		return err
	}
	if route.table != table || route.index == 0 || route.indirect {
		return syscall.ENETUNREACH
	}
	dev, err := net.InterfaceByIndex(int(route.index))
	if err != nil {
		return err
	}
	if dev.Name != "lo" || dev.Flags&net.FlagLoopback == 0 {
		return syscall.ENETUNREACH
	}
	return nil
}

func checkPath(ctx context.Context, source netip.Addr, target netip.AddrPort, protocol string, r Resources, lan string) error {
	if lan == "" {
		return checkRoutes(ctx, source, target, protocol, r)
	}
	return checkLAN(ctx, source, target, protocol, r, lan)
}

// Verify the ordinary target route before binding to a device. Forcing the
// interface alone can hide an earlier policy routing the LAN into a tunnel.
func checkLAN(ctx context.Context, source netip.Addr, target netip.AddrPort, protocol string, r Resources, lan string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fail := func(err error) error {
		return &CheckError{Reason: ErrNoRoute, Object: fmt.Sprintf("%s %s on %s", protocol, target, lan), Err: err}
	}
	dev, err := net.InterfaceByName(lan)
	if err != nil {
		return fail(err)
	}
	if dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 {
		return fail(syscall.ENETDOWN)
	}
	if source.IsValid() {
		addrs, e := dev.Addrs()
		if e != nil {
			return fail(e)
		}
		for _, a := range addrs {
			prefix, e := netip.ParsePrefix(a.String())
			if e != nil {
				return fail(e)
			}
			if prefix.Contains(source) {
				return &CheckError{Reason: ErrTargetConflict, Object: "source on " + lan, Err: ErrDenied}
			}
		}
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	if dev.Index <= 0 || dev.Index > math.MaxInt32 {
		return fail(syscall.ENODEV)
	}
	index := uint32(dev.Index)
	if err = lookupRoute(fd, target.Addr(), netip.Addr{}, protocol, 0, 0, index); err != nil {
		return fail(err)
	}
	if source.IsValid() && r.MarkBit != 0 {
		if err = lookupRoute(fd, source, target.Addr(), protocol, r.socketMark(lan), r.Table, index); err != nil {
			return fail(err)
		}
	}
	return nil
}
