//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"syscall"
)

func (h *linuxSourceHost) dial(ctx context.Context, source netip.Addr, target netip.AddrPort, lan string, bound func(netip.AddrPort) error) (net.Conn, error) {
	resources := h.routing

	if err := checkPath(ctx, source, target, tcpProtocol, resources, lan); err != nil {
		return nil, err
	}
	network := "tcp4"
	if source.Is6() {
		network = "tcp6"
	}
	d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var local netip.AddrPort
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			if sockErr = configureSocket(int(fd), source.Is6(), resources.socketMark(lan), lan); sockErr == nil {
				local, sockErr = bindSource(int(fd), source)
			}
		})
		if err = errors.Join(err, sockErr); err != nil || bound == nil {
			return err
		}
		return bound(local)
	}}
	return d.DialContext(ctx, network, target.String())
}

// bindSource binds before the dialer connects, so that the tuple is known
// before the first packet.
func bindSource(fd int, source netip.Addr) (netip.AddrPort, error) {
	var local syscall.Sockaddr
	if source.Is4() {
		local = &syscall.SockaddrInet4{Addr: source.As4()}
	} else {
		local = &syscall.SockaddrInet6{Addr: source.As16()}
	}
	if err := syscall.Bind(fd, local); err != nil {
		return netip.AddrPort{}, fmt.Errorf("transparent TCP bind: %w", err)
	}
	local, err := syscall.Getsockname(fd)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port := 0
	switch a := local.(type) {
	case *syscall.SockaddrInet4:
		port = a.Port
	case *syscall.SockaddrInet6:
		port = a.Port
	}
	return netip.AddrPortFrom(source, uint16(port&math.MaxUint16)), nil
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
	if lan != "" {
		mark = 0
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
