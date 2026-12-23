//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Address is one address of an interface.
type Address struct {
	// Prefix is the address with its prefix length, not masked.
	Prefix netip.Prefix
	Index  int
	// Flags holds the IFA_F_* bits.
	Flags uint32
	// Created is the kernel's time stamp of the creation. It tells an
	// address from a later one with the same text.
	Created uint32
	Scope   uint8
}

// Tentative reports that duplicate address detection has not finished.
func (a Address) Tentative() bool { return a.Flags&unix.IFA_F_TENTATIVE != 0 && !a.Duplicate() }

// Duplicate reports that another machine on the link has the address.
func (a Address) Duplicate() bool { return a.Flags&unix.IFA_F_DADFAILED != 0 }

// Permanent reports that the address does not expire.
func (a Address) Permanent() bool { return a.Flags&unix.IFA_F_PERMANENT != 0 }

// secondary reports that an IPv4 address lives only as long as the first
// one of its subnet, unless the interface promotes it.
func (a Address) secondary() bool {
	return a.Prefix.Addr().Is4() && a.Flags&unix.IFA_F_SECONDARY != 0
}

// Addresses lists the addresses of all interfaces in one family.
func Addresses(ctx context.Context, v6 bool) ([]Address, error) {
	header := make([]byte, unix.SizeofIfAddrmsg)
	header[0] = FamilyID(v6)
	rows, err := Exchange(ctx, unix.NETLINK_ROUTE, netlink.Message{Header: netlink.Header{Type: unix.RTM_GETADDR, Flags: netlink.Request | netlink.Dump}, Data: header})
	if err != nil {
		return nil, err
	}
	out := make([]Address, 0, len(rows))
	for _, row := range rows {
		a, e := decodeAddress(row.Data)
		if e != nil {
			return nil, e
		}
		if a.Prefix.Addr().Is6() == v6 {
			out = append(out, a)
		}
	}
	return out, nil
}

// decodeAddress decodes the payload of an address message.
func decodeAddress(b []byte) (Address, error) {
	if len(b) < unix.SizeofIfAddrmsg {
		return Address{}, unix.EPROTO
	}
	a := Address{Flags: uint32(b[2]), Scope: b[3], Index: int(binary.NativeEndian.Uint32(b[4:]))}
	d, err := netlink.NewAttributeDecoder(b[unix.SizeofIfAddrmsg:])
	if err != nil {
		return a, err
	}
	var local, peer netip.Addr
	for d.Next() {
		switch d.Type() {
		case unix.IFA_LOCAL:
			local, _ = netip.AddrFromSlice(d.Bytes())
		case unix.IFA_ADDRESS:
			peer, _ = netip.AddrFromSlice(d.Bytes())
		case unix.IFA_FLAGS:
			a.Flags = d.Uint32()
		case unix.IFA_CACHEINFO:
			if v := d.Bytes(); len(v) >= unix.SizeofIfaCacheinfo {
				a.Created = binary.NativeEndian.Uint32(v[8:])
			}
		}
	}
	if err = d.Err(); err != nil {
		return a, err
	}
	// On a point-to-point link the plain attribute is the other end.
	if !local.IsValid() {
		local = peer
	}
	a.Prefix = netip.PrefixFrom(local, int(b[1]))
	if !a.Prefix.IsValid() {
		return a, unix.EPROTO
	}
	return a, nil
}

// AddAddress adds a permanent address. An address that exists is an error.
func AddAddress(ctx context.Context, index int, p netip.Prefix) error {
	return changeAddress(ctx, unix.RTM_NEWADDR, netlink.Create|netlink.Excl, index, p)
}

// DeleteAddress deletes an address read before. It is no error when the
// address is gone. DeleteAddress refuses with ErrOwnerConflict when the
// address was created again since or when the kernel would delete others
// with it.
func DeleteAddress(ctx context.Context, a Address) error {
	all, err := Addresses(ctx, a.Prefix.Addr().Is6())
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(b Address) bool { return b.Index == a.Index && b.Prefix == a.Prefix })
	if i < 0 {
		return nil
	}
	if all[i].Created != a.Created {
		return Conflict(ErrOwnerConflict, fmt.Sprintf("address %s: created again by somebody else", a.Prefix))
	}
	if a.Prefix.Addr().Is4() && !all[i].secondary() {
		if err = a.dependents(all); err != nil {
			return err
		}
	}
	err = changeAddress(ctx, unix.RTM_DELADDR, 0, a.Index, a.Prefix)
	if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

// dependents finds the secondary addresses that go with the first one of
// their subnet.
func (a Address) dependents(all []Address) error {
	for _, other := range all {
		if other.Index != a.Index || !other.secondary() || other.Prefix.Masked() != a.Prefix.Masked() {
			continue
		}
		promote, e := promotes(a.Index)
		if e != nil {
			return e
		}
		if !promote {
			return Conflict(ErrOwnerConflict, fmt.Sprintf("address %s: the system would remove %s with it", a.Prefix, other.Prefix))
		}
		return nil
	}
	return nil
}

// promotes reads whether the interface keeps secondary addresses.
func promotes(index int) (bool, error) {
	link, err := net.InterfaceByIndex(index)
	if err != nil {
		return false, err
	}
	for _, name := range []string{"all", link.Name} {
		b, e := fs.ReadFile(os.DirFS("/proc/sys/net/ipv4/conf"), name+"/promote_secondaries")
		if e != nil {
			return false, e
		}
		if strings.TrimSpace(string(b)) != "0" {
			return true, nil
		}
	}
	return false, nil
}

func changeAddress(ctx context.Context, typ netlink.HeaderType, flags netlink.HeaderFlags, index int, p netip.Prefix) error {
	bits := p.Bits() // negative for an invalid prefix
	if bits < 0 || bits > math.MaxUint8 || index <= 0 || index > math.MaxInt32 {
		return ErrInvalid
	}
	ae := netlink.NewAttributeEncoder()
	ae.Bytes(unix.IFA_LOCAL, p.Addr().AsSlice())
	ae.Bytes(unix.IFA_ADDRESS, p.Addr().AsSlice())
	attrs, err := ae.Encode()
	if err != nil {
		return err
	}
	header := make([]byte, unix.SizeofIfAddrmsg, unix.SizeofIfAddrmsg+len(attrs))
	header[0], header[1] = FamilyID(p.Addr().Is6()), byte(bits)
	binary.NativeEndian.PutUint32(header[4:], uint32(index))
	_, err = Exchange(ctx, unix.NETLINK_ROUTE, netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request | netlink.Acknowledge | flags}, Data: append(header, attrs...)})
	return err
}
