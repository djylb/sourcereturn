//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink_conntrack.h. Keep the original nested tuple verbatim for
// the update. No lookup or update ever creates a connection.
const (
	nfHeaderSize = 4
	ctUpdate     = unix.NFNL_SUBSYS_CTNETLINK << 8
	ctList       = ctUpdate + 1
	ctOriginal   = 1
	ctMark       = 8
	ctID         = 12
	ctZone       = 18
	ctMask       = 21
	tupleIP      = 1
	tupleProto   = 2
	tupleZone    = 3
	ipDest4      = 2
	ipDest6      = 4
	protoPort    = 3
)

type trackedFlow struct {
	tuple                 []byte
	target                netip.AddrPort
	mark, id              uint32
	tcp, otherZone, hasID bool
}

func (f *trackedFlow) decodeTuple(d *netlink.AttributeDecoder) error {
	var addr netip.Addr
	var port uint16
	for d.Next() {
		switch d.Type() {
		case tupleIP:
			d.Nested(func(ip *netlink.AttributeDecoder) error {
				for ip.Next() {
					if ip.Type() == ipDest4 || ip.Type() == ipDest6 {
						addr, _ = netip.AddrFromSlice(ip.Bytes())
					}
				}
				return ip.Err()
			})
		case tupleProto:
			d.Nested(func(proto *netlink.AttributeDecoder) error {
				proto.ByteOrder = binary.BigEndian
				for proto.Next() {
					switch proto.Type() {
					case 1:
						f.tcp = proto.Uint8() == unix.IPPROTO_TCP
					case protoPort:
						port = proto.Uint16()
					}
				}
				return proto.Err()
			})
		case tupleZone:
			f.otherZone = f.otherZone || d.Uint16() != 0
		}
	}
	f.target = netip.AddrPortFrom(addr, port)
	return d.Err()
}

func decodeFlow(b []byte) (trackedFlow, error) {
	var f trackedFlow
	if len(b) < nfHeaderSize {
		return f, unix.EPROTO
	}
	d, err := netlink.NewAttributeDecoder(b[nfHeaderSize:])
	if err != nil {
		return f, err
	}
	d.ByteOrder = binary.BigEndian
	for d.Next() {
		switch d.Type() {
		case ctOriginal:
			f.tuple = d.Bytes()
			d.Nested(f.decodeTuple)
		case ctMark:
			f.mark = d.Uint32()
		case ctID:
			f.id, f.hasID = d.Uint32(), true
		case ctZone:
			f.otherZone = f.otherZone || d.Uint16() != 0
		}
	}
	if len(f.tuple) == 0 || f.tcp && !f.target.IsValid() {
		return f, unix.EPROTO
	}
	return f, d.Err()
}

func visitTracked(ctx context.Context, v6 bool, bit uint32, visit func(trackedFlow) error) error {
	c, err := openNetlink(ctx, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	m := netlink.Message{Header: netlink.Header{Type: ctList, Flags: netlink.Request | netlink.Dump}, Data: []byte{familyID(v6), 0, 0, 0}}
	if bit != 0 {
		a := netlink.NewAttributeEncoder()
		a.ByteOrder = binary.BigEndian
		a.Uint32(ctMark, bit)
		a.Uint32(ctMask, bit)
		data, e := a.Encode()
		if e != nil {
			return e
		}
		m.Data = append(m.Data, data...)
	}
	req, err := c.Send(m)
	if err != nil {
		return diagnostic("connection tracking", err)
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return streamTracked(ctx, raw, req.Header.Sequence, bit, visit)
}
func streamTracked(ctx context.Context, raw syscall.RawConn, seq, bit uint32, visit func(trackedFlow) error) error {
	// Receive assembles the entire multipart dump. Read one kernel
	// datagram at a time instead, preserving the socket deadline.
	const bufferSize = 64 << 10
	buf := make([]byte, bufferSize)
	for ctx.Err() == nil {
		rows, e := readTracked(raw, buf)
		if e != nil {
			return e
		}
		for _, row := range rows {
			if row.Header.Seq != seq || row.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return unix.EINTR
			}
			switch row.Header.Type {
			case unix.NLMSG_ERROR, unix.NLMSG_DONE:
				return dumpResult(row)
			case ctUpdate:
				f, e := decodeFlow(row.Data)
				if e != nil {
					return e
				}
				if bit == 0 || f.mark&bit != 0 {
					if e = visit(f); e != nil {
						return e
					}
				}
			default:
				return unix.EPROTO
			}
		}
	}
	return ctx.Err()
}

func readTracked(raw syscall.RawConn, buf []byte) ([]syscall.NetlinkMessage, error) {
	var n int
	var recvErr error
	err := raw.Read(func(fd uintptr) bool {
		var src unix.Sockaddr
		n, src, recvErr = unix.Recvfrom(int(fd), buf, unix.MSG_TRUNC)
		if recvErr == nil {
			addr, ok := src.(*unix.SockaddrNetlink)
			if !ok || addr.Pid != 0 || n > len(buf) {
				recvErr = unix.EPROTO
			}
		}
		return !errors.Is(recvErr, unix.EAGAIN)
	})
	if err != nil || recvErr != nil {
		return nil, errors.Join(err, recvErr)
	}
	return syscall.ParseNetlinkMessage(buf[:n])
}

func dumpResult(row syscall.NetlinkMessage) error {
	if len(row.Data) >= nfHeaderSize {
		if code := binary.NativeEndian.Uint32(row.Data); code != 0 {
			return unix.Errno(-code)
		}
	}
	if row.Header.Type != unix.NLMSG_DONE {
		return unix.EPROTO
	}
	return nil
}

func (f *trackedFlow) clear(ctx context.Context, bit uint32) error {
	if !f.hasID {
		return unix.EPROTO
	}
	a := netlink.NewAttributeEncoder()
	a.ByteOrder = binary.BigEndian
	a.Bytes(ctOriginal|unix.NLA_F_NESTED, f.tuple)
	a.Uint32(ctID, f.id)
	a.Uint32(ctMark, 0)
	a.Uint32(ctMask, bit)
	b, err := a.Encode()
	if err != nil {
		return err
	}
	m := netlink.Message{Header: netlink.Header{Type: ctUpdate, Flags: netlink.Request | netlink.Acknowledge}, Data: append([]byte{familyID(f.target.Addr().Is6()), 0, 0, 0}, b...)}
	_, err = exchange(ctx, unix.NETLINK_NETFILTER, m)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func (h *linuxSourceHost) clearMarks(ctx context.Context, verified bool) error {
	c := h.state.Config
	for _, v6 := range []bool{false, true} {
		if !hasFamily(c.DedicatedTCP, v6) {
			continue
		}
		for _, write := range []bool{true, false} {
			err := visitTracked(ctx, v6, c.MarkBit, func(f trackedFlow) error {
				if !f.owned(c) || f.mark&c.MarkBit == 0 {
					return nil
				}
				if !verified || !write {
					return fmt.Errorf("%w: retaining tracked marks and pending cleanup", ErrConflict)
				}
				return f.clear(ctx, c.MarkBit)
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (f *trackedFlow) owned(c Config) bool {
	return f.tcp && !f.otherZone && slices.Contains(c.DedicatedTCP, f.target)
}

func (u *inventory) tracked(ctx context.Context, c Config, active bool) error {
	for _, v6 := range []bool{false, true} {
		bits := []uint32{0}
		if active {
			bits[0] = c.MarkBit
			if c.LANMark != 0 {
				bits = append(bits, c.LANMark)
			}
		}
		for _, bit := range bits {
			err := visitTracked(ctx, v6, bit, func(f trackedFlow) error {
				mask := f.mark
				if active && f.owned(c) {
					mask &^= c.MarkBit
				}
				if mask != 0 {
					u.useMask(mask, fmt.Sprintf("conntrack %s mark %#x", familyArg(v6), f.mark))
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}
