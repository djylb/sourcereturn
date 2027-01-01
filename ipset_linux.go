//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/djylb/sourcereturn/netown"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink ip_set.h. Protocol 6 and hash:ip,port revision 1 support
// both families and per-entry timeouts without a userspace set tool.
const (
	setNameAttr    = 2
	setTypeAttr    = 3
	setRevision    = 4
	setFamily      = 5
	setCreate      = 2
	setDestroy     = 3
	setAdd         = 9
	setHeader      = 12
	setProtocol    = 6
	setType        = "hash:ip,port"
	setData        = 7
	setTimeout     = 6
	setProto       = 7
	setPort        = 4
	setMaxElem     = 19
	errSetHashFull = unix.Errno(4352) // IPSET_ERR_HASH_FULL
)

func (e lanEndpoint) setCommand(ctx context.Context, cmd netlink.HeaderType) error {
	a := netlink.NewAttributeEncoder()
	a.Uint8(1, setProtocol)
	a.String(setNameAttr, e.set)
	flags := netlink.Request
	switch cmd {
	case setCreate:
		flags |= netlink.Excl | netlink.Create
		a.String(setTypeAttr, setType)
		a.Uint8(setRevision, 1)
		a.Uint8(setFamily, netown.FamilyID(e.target.Addr().Is6()))
		a.Nested(setData, func(d *netlink.AttributeEncoder) error {
			d.ByteOrder = binary.BigEndian
			d.Uint32(setTimeout|unix.NLA_F_NET_BYTEORDER, 0)
			// maxelem limits growth, not the initial allocation. Use the
			// entire 32-bit field instead of the default 65,536 members.
			d.Uint32(setMaxElem|unix.NLA_F_NET_BYTEORDER, math.MaxUint32)
			return nil
		})
	case setHeader, setDestroy:
	default:
		return ErrInvalid
	}
	if cmd != setHeader {
		flags |= netlink.Acknowledge
	}
	data, err := a.Encode()
	if err != nil {
		return err
	}
	msg := netlink.Message{Header: netlink.Header{Type: unix.NFNL_SUBSYS_IPSET<<8 | cmd, Flags: flags}, Data: append([]byte{0, 0, 0, 0}, data...)}
	rows, err := netown.Exchange(ctx, unix.NETLINK_NETFILTER, msg)
	if err != nil || cmd != setHeader {
		return err
	}
	return e.verifySet(rows)
}

func (e lanEndpoint) verifySet(rows []netlink.Message) error {
	if len(rows) != 1 || len(rows[0].Data) < 4 {
		return unix.EPROTO
	}
	d, err := netlink.NewAttributeDecoder(rows[0].Data[4:])
	if err != nil {
		return err
	}
	var name, typ string
	var family, revision uint8
	for d.Next() {
		switch d.Type() {
		case setNameAttr:
			name = d.String()
		case setTypeAttr:
			typ = d.String()
		case setRevision:
			revision = d.Uint8()
		case setFamily:
			family = d.Uint8()
		}
	}
	if d.Err() != nil || name != e.set || typ != setType || revision != 1 || family != netown.FamilyID(e.target.Addr().Is6()) {
		return conflict(ErrOwnerConflict, e.set)
	}
	return nil
}

func (p *ipSourceObjects) xtSets(ctx context.Context, cmd netlink.HeaderType) (int, error) {
	count := 0
	var result error
	p.endpoints(func(e lanEndpoint) {
		if result != nil && cmd != setDestroy {
			return
		}
		err := e.setCommand(ctx, setHeader)
		switch {
		case errors.Is(err, unix.ENOENT):
			if cmd == setCreate {
				result = setSupport(e.setCommand(ctx, setCreate))
				if result == nil {
					p.acknowledge()
				}
			}
		case err != nil:
			result = errors.Join(result, netown.Diagnostic(e.set, setSupport(err)))
		default:
			count++
			if cmd == setDestroy {
				const grace = 250 * time.Millisecond
				release, cancel := context.WithTimeout(ctx, grace)
				defer cancel()
				result = errors.Join(result, netown.Bounded(release, func(ctx context.Context) error {
					const setBusy = unix.Errno(4100)
					err := e.setCommand(ctx, setDestroy)
					if errors.Is(err, setBusy) {
						return errors.Join(unix.EBUSY, err)
					}
					if errors.Is(err, unix.ENOENT) {
						return nil
					}
					return err
				}))
			}
		}
	})
	return count, result
}

// setSupport names a kernel without ipset, or without its hash:ip,port type.
// The kernel answers EINVAL for a subsystem that is not there.
func setSupport(err error) error {
	const unknownType = unix.Errno(4098) // IPSET_ERR_FIND_TYPE
	for _, missing := range []error{unix.EPROTONOSUPPORT, unix.EINVAL, unknownType} {
		if errors.Is(err, missing) {
			return &CheckError{Reason: ErrToolMissing, Object: "kernel support for ipset " + setType, Err: err}
		}
	}
	return err
}

func setWriteError(err error) error {
	if errors.Is(err, errSetHashFull) {
		return fmt.Errorf("LAN ipset hash is full, wait for expired flow keys to be released: %w", errors.Join(ErrTemporary, err))
	}
	return err
}

func (e lanEndpoint) appendSet(messages []netlink.Message, group []timedKey) ([]netlink.Message, error) {
	for _, k := range group {
		v := k.visitor
		a := netlink.NewAttributeEncoder()
		a.Uint8(1, setProtocol)
		a.String(setNameAttr, e.set)

		a.Nested(setData, func(d *netlink.AttributeEncoder) error {
			d.ByteOrder = binary.BigEndian
			d.Nested(1, func(ip *netlink.AttributeEncoder) error {
				kind := uint16(1)
				if v.Addr().Is6() {
					kind++
				}
				ip.Bytes(kind|unix.NLA_F_NET_BYTEORDER, v.Addr().AsSlice())
				return nil
			})
			proto := byte(unix.IPPROTO_TCP)
			if e.protocol == udpProtocol {
				proto = unix.IPPROTO_UDP
			}
			d.Uint8(setProto, proto)
			d.Uint16(setPort|unix.NLA_F_NET_BYTEORDER, v.Port())
			seconds := max(1, (k.ttl+time.Second-1)/time.Second)
			if seconds > liveLease/time.Second+1 {
				return ErrInvalid
			}
			ttl := uint32(seconds)
			d.Uint32(setTimeout|unix.NLA_F_NET_BYTEORDER, ttl)
			return nil
		})

		data, err := a.Encode()
		if err != nil {
			return nil, err
		}
		messages = append(messages, netlink.Message{Header: netlink.Header{Type: unix.NFNL_SUBSYS_IPSET<<8 | setAdd, Flags: netlink.Request | netlink.Acknowledge}, Data: append([]byte{0, 0, 0, 0}, data...)})
	}
	return messages, nil
}
