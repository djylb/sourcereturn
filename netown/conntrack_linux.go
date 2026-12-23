//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink_conntrack.h. Keep the original nested tuple verbatim for
// a change. No lookup or update ever creates a connection.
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
	ctDelete     = ctUpdate + 2
	ipSource4    = 1
	ipDest4      = 2
	ipSource6    = 3
	ipDest6      = 4
	protoNumber  = 1
	protoSource  = 2
	protoDest    = 3
)

// Flow is one tracked connection in its original direction.
type Flow struct {
	tuple    []byte
	Target   netip.AddrPort // zero port for protocols without one
	Source   netip.AddrPort
	Mark, id uint32
	Zone     uint16
	Protocol uint8
	hasID    bool
}

func (f *Flow) decodeTuple(d *netlink.AttributeDecoder) error {
	var src, dst netip.Addr
	var from, to uint16
	for d.Next() {
		switch d.Type() {
		case tupleIP:
			d.Nested(func(ip *netlink.AttributeDecoder) error {
				for ip.Next() {
					switch ip.Type() {
					case ipSource4, ipSource6:
						src, _ = netip.AddrFromSlice(ip.Bytes())
					case ipDest4, ipDest6:
						dst, _ = netip.AddrFromSlice(ip.Bytes())
					}
				}
				return ip.Err()
			})
		case tupleProto:
			d.Nested(func(proto *netlink.AttributeDecoder) error {
				proto.ByteOrder = binary.BigEndian
				for proto.Next() {
					switch proto.Type() {
					case protoNumber:
						f.Protocol = proto.Uint8()
					case protoSource:
						from = proto.Uint16()
					case protoDest:
						to = proto.Uint16()
					}
				}
				return proto.Err()
			})
		case tupleZone:
			f.Zone = max(f.Zone, d.Uint16())
		}
	}
	f.Source, f.Target = netip.AddrPortFrom(src, from), netip.AddrPortFrom(dst, to)
	return d.Err()
}

// DecodeFlow decodes one message of a connection listing.
func DecodeFlow(b []byte) (Flow, error) {
	var f Flow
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
			f.Mark = d.Uint32()
		case ctID:
			f.id, f.hasID = d.Uint32(), true
		case ctZone:
			f.Zone = max(f.Zone, d.Uint16())
		}
	}
	if len(f.tuple) == 0 || f.Protocol == unix.IPPROTO_TCP && !f.Target.IsValid() {
		return f, unix.EPROTO
	}
	return f, d.Err()
}

// VisitFlows calls visit for each tracked connection of a family. A mark
// bit limits the listing to connections that carry it.
func VisitFlows(ctx context.Context, v6 bool, bit uint32, visit func(Flow) error) error {
	c, err := OpenNetlink(ctx, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	m := netlink.Message{Header: netlink.Header{Type: ctList, Flags: netlink.Request | netlink.Dump}, Data: []byte{FamilyID(v6), 0, 0, 0}}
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
		return Diagnostic("connection tracking", err)
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return streamFlows(ctx, raw, req.Header.Sequence, bit, visit)
}

func streamFlows(ctx context.Context, raw syscall.RawConn, seq, bit uint32, visit func(Flow) error) error {
	// Receive assembles the entire multipart dump. Read one kernel
	// datagram at a time instead, preserving the socket deadline.
	const bufferSize = 64 << 10
	buf := make([]byte, bufferSize)
	for ctx.Err() == nil {
		rows, e := readFlows(raw, buf)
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
				f, e := DecodeFlow(row.Data)
				if e != nil {
					return e
				}
				if bit == 0 || f.Mark&bit != 0 {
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

func readFlows(raw syscall.RawConn, buf []byte) ([]syscall.NetlinkMessage, error) {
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

// ClearMark clears one bit of the connection's mark. A connection that
// ended counts as cleared.
func (f *Flow) ClearMark(ctx context.Context, bit uint32) error {
	return f.change(ctx, ctUpdate, func(a *netlink.AttributeEncoder) {
		a.Uint32(ctMark, 0)
		a.Uint32(ctMask, bit)
	})
}

// Delete makes the kernel forget this connection. A connection that ended
// counts as forgotten. The kernel can give the identity to a later
// connection only if that has the same endpoints.
func (f *Flow) Delete(ctx context.Context) error {
	return f.change(ctx, ctDelete, func(*netlink.AttributeEncoder) {})
}

func (f *Flow) change(ctx context.Context, operation netlink.HeaderType, encode func(*netlink.AttributeEncoder)) error {
	if !f.hasID {
		return unix.EPROTO
	}
	a := netlink.NewAttributeEncoder()
	a.ByteOrder = binary.BigEndian
	a.Bytes(ctOriginal|unix.NLA_F_NESTED, f.tuple)
	a.Uint32(ctID, f.id)
	if f.Zone != 0 {
		a.Uint16(ctZone, f.Zone)
	}
	encode(a)
	b, err := a.Encode()
	if err != nil {
		return err
	}
	m := netlink.Message{Header: netlink.Header{Type: operation, Flags: netlink.Request | netlink.Acknowledge}, Data: append([]byte{FamilyID(f.Target.Addr().Is6()), 0, 0, 0}, b...)}
	_, err = Exchange(ctx, unix.NETLINK_NETFILTER, m)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}
