//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
)

func (h *linuxSourceHost) dial(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	// Consult the same kernel FIB lookup as outbound path diagnostics.
	// The ordinary reply must go to a unicast route and only the marked
	// reply may use the private local table. A local interface address
	// (including an address added since startup) thus cannot be borrowed.
	for _, mark := range []uint32{0, h.state.Config.MarkBit} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rows, err := ipRecords(ctx, familyArg(source.Is6()), routeKind, "get", "fibmatch", source.String(), "from", target.Addr().String(), "mark", strconv.FormatUint(uint64(mark), 10), "ipproto", tcpProtocol)
		if err != nil {
			return nil, fmt.Errorf("transparent return route from %s: %w", target, err)
		}
		if len(rows) != 1 || rows[0].field("dst") == "" {
			return nil, fmt.Errorf("%w: ambiguous transparent return route", ErrConflict)
		}
		route := rows[0]
		if mark == 0 {
			if route.field("type") != "" && !route.named("type", "unicast", "1") {
				return nil, fmt.Errorf("%w: visitor has no independent unicast return route", ErrConflict)
			}
		} else if table, e := route.number("table"); e != nil || table != h.state.Config.Table || !route.named("type", "local", "2") || route.field("dev") != "lo" {
			return nil, fmt.Errorf("%w: marked TCP reply does not use the dedicated local table", ErrConflict)
		}
	}
	network := "tcp4"
	if source.Is6() {
		network = "tcp6"
	}
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0)), Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) { sockErr = configureSocket(int(fd), source.Is6(), h.state.Config.MarkBit) })
		return errors.Join(err, sockErr)
	}}
	return d.DialContext(ctx, network, target.String())
}

// IPV6_TRANSPARENT (Linux UAPI) is missing from the frozen syscall package.
const ipv6Transparent = 75

func configureSocket(fd int, v6 bool, bit uint32) error {
	level, option := syscall.IPPROTO_IP, syscall.IP_TRANSPARENT
	if v6 {
		level, option = syscall.IPPROTO_IPV6, ipv6Transparent
	}
	if err := syscall.SetsockoptInt(fd, level, option, 1); err != nil {
		return fmt.Errorf("enable transparent TCP: %w", err)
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

func probeSocket(v6 bool, bit uint32) error {
	family := syscall.AF_INET
	if v6 {
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if err != nil {
		return err
	}
	return errors.Join(configureSocket(fd, v6, bit), syscall.Close(fd))
}
