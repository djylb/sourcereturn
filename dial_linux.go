//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
)

func (h *linuxSourceHost) dial(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	resources := h.routing
	lan := ""
	if slices.Contains(h.forwarded.TCP, target) {
		lan = h.forwarded.Interface
	}
	if err := checkPath(ctx, source, target, tcpProtocol, resources, lan); err != nil {
		return nil, err
	}
	network := "tcp4"
	if source.Is6() {
		network = "tcp6"
	}
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0)), Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) { sockErr = configureSocket(int(fd), source.Is6(), resources.MarkBit, lan) })
		return errors.Join(err, sockErr)
	}}
	return d.DialContext(ctx, network, target.String())
}

// IPV6_TRANSPARENT (Linux UAPI) is missing from the frozen syscall package.
const ipv6Transparent = 75

func configureSocket(fd int, v6 bool, bit uint32, lan string) error {
	if lan != "" {
		if err := syscall.BindToDevice(fd, lan); err != nil {
			return err
		}
	}
	level, option := syscall.IPPROTO_IP, syscall.IP_TRANSPARENT
	if v6 {
		level, option = syscall.IPPROTO_IPV6, ipv6Transparent
	}
	if err := syscall.SetsockoptInt(fd, level, option, 1); err != nil {
		return fmt.Errorf("enable transparent socket: %w", err)
	}
	mark, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK)
	if err != nil {
		return err
	}
	if err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, mark|int(bit)); err != nil {
		return fmt.Errorf("apply SO_MARK: %w", err)
	}
	return nil
}

func probeSocket(v6 bool, bit uint32, protocol string) error {
	family := syscall.AF_INET
	if v6 {
		family = syscall.AF_INET6
	}
	kind := syscall.SOCK_STREAM
	if protocol == udpProtocol {
		kind = syscall.SOCK_DGRAM
	}
	fd, err := syscall.Socket(family, kind|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if protocol == udpProtocol {
		return errors.Join(configureUDP(fd, v6, bit, ""), syscall.Close(fd))
	}
	return errors.Join(configureSocket(fd, v6, bit, ""), syscall.Close(fd))
}
