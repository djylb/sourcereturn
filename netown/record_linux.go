//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// PriorityField is the key of a policy rule's priority.
const PriorityField = "priority"

// Listing selects a kernel table.
type Listing int

// The two parts of policy routing.
const (
	Routes Listing = iota
	Rules
)

// RoutingRecord holds all attributes of a route or policy rule. The common
// ones have the names and numeric values that ip -N -j prints.
type RoutingRecord map[string]json.RawMessage

// Field returns an attribute without quotes, empty if absent.
func (r RoutingRecord) Field(k string) string {
	return strings.Trim(string(r[k]), "\"")
}

// Named compares an enum. iproute2 releases can print symbolic or numeric names for UAPI enums.
func (r RoutingRecord) Named(key, name, num string) bool {
	v := r.Field(key)
	return v == name || v == num
}

// Number parses an attribute.
func (r RoutingRecord) Number(k string) (uint32, error) {
	n, err := strconv.ParseUint(r.Field(k), 0, 32)
	return uint32(n), err
}

// Records lists the routes or the policy rules of all tables. A kernel
// without IPv6 has none in that family.
func Records(ctx context.Context, v6 bool, list Listing) ([]RoutingRecord, error) {
	typ := netlink.HeaderType(unix.RTM_GETROUTE)
	if list == Rules {
		typ = unix.RTM_GETRULE
	}
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = FamilyID(v6)
	rows, err := Exchange(ctx, unix.NETLINK_ROUTE, netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request | netlink.Dump}, Data: header})
	if v6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]RoutingRecord, 0, len(rows))
	for _, row := range rows {
		// Such a kernel can also answer with the rows of other families.
		if len(row.Data) > 0 && row.Data[0] != header[0] {
			continue
		}
		rec, e := decodeRouting(row.Data, list)
		if e != nil {
			return nil, e
		}
		out = append(out, rec)
	}
	return out, nil
}

func number(v uint32) json.RawMessage { return json.RawMessage(strconv.FormatUint(uint64(v), 10)) }

func quoted(v uint32) json.RawMessage { return json.RawMessage(fmt.Sprintf("%q", number(v))) }

// volatileFlags change with the state of a device or an offload, not with
// the configuration of a route.
const volatileFlags = unix.RTNH_F_DEAD | unix.RTNH_F_LINKDOWN | unix.RTNH_F_UNRESOLVED | unix.RTNH_F_OFFLOAD | unix.RTNH_F_TRAP |
	unix.RTM_F_OFFLOAD | unix.RTM_F_TRAP | unix.RTM_F_OFFLOAD_FAILED

// decodeRouting keeps every attribute, so that different objects never have
// equal records. The names and values are durable in the journals of
// callers. An attribute without a name here is kept as raw bytes under its
// number. It makes an otherwise identical private object fail the
// verification of its owner.
func decodeRouting(b []byte, list Listing) (RoutingRecord, error) {
	if len(b) < unix.SizeofRtMsg {
		return nil, unix.EPROTO
	}
	d, err := netlink.NewAttributeDecoder(b[unix.SizeofRtMsg:])
	if err != nil {
		return nil, err
	}
	r := RoutingRecord{"table": quoted(uint32(b[4]))}
	if b[3] != 0 {
		r["tos"] = number(uint32(b[3]))
	}
	flags := binary.NativeEndian.Uint32(b[8:])
	if list == Rules {
		r.rule(b, flags&^unix.FIB_RULE_IIF_DETACHED, d)
	} else {
		r.route(b, flags&^volatileFlags, d)
	}
	return r, d.Err()
}

func (r RoutingRecord) rule(b []byte, flags uint32, d *netlink.AttributeDecoder) {
	if b[7] != unix.FR_ACT_TO_TBL || b[5] != 0 || b[6] != 0 || flags != 0 {
		r["not"] = number(flags)
	}
	if b[7] != unix.FR_ACT_TO_TBL {
		r["action"] = number(uint32(b[7]))
	}
	r["src"] = json.RawMessage(`"all"`)
	if b[2] != 0 {
		r["src"] = prefix(b[0], nil, b[2])
	}
	if b[1] != 0 {
		r["dst"] = prefix(b[0], nil, b[1])
	}
	r[PriorityField] = number(0)
	for d.Next() {
		switch d.Type() {
		case unix.FRA_SRC:
			r["src"] = prefix(b[0], d.Bytes(), b[2])
		case unix.FRA_DST:
			r["dst"] = prefix(b[0], d.Bytes(), b[1])
		default:
			r.ruleAttr(d)
		}
	}
}

func (r RoutingRecord) route(b []byte, flags uint32, d *netlink.AttributeDecoder) {
	r["type"] = quoted(uint32(b[7]))
	r["protocol"] = quoted(uint32(b[5]))
	r["flags"] = json.RawMessage("[]")
	if flags != 0 {
		r["flags"] = json.RawMessage(fmt.Sprintf("[%d]", flags))
	}
	r["dst"] = json.RawMessage(`"default"`)
	if b[1] != 0 {
		r["dst"] = prefix(b[0], nil, b[1])
	}
	if b[2] != 0 {
		r["from"] = prefix(b[0], nil, b[2])
	}
	if b[6] != 0 {
		r["scope"] = quoted(uint32(b[6]))
	}
	for d.Next() {
		switch d.Type() {
		case unix.RTA_DST:
			r["dst"] = prefix(b[0], d.Bytes(), b[1])
		case unix.RTA_SRC:
			r["from"] = prefix(b[0], d.Bytes(), b[2])
		default:
			r.routeAttr(d)
		}
	}
}

// prefix names a network. Without an address it is the one of zeros.
func prefix(family byte, addr []byte, bits byte) json.RawMessage {
	a, ok := netip.AddrFromSlice(addr)
	if !ok {
		a = netip.IPv4Unspecified()
		if family == unix.AF_INET6 {
			a = netip.IPv6Unspecified()
		}
	}
	return json.RawMessage(strconv.Quote(a.String() + "/" + strconv.Itoa(int(bits))))
}

// raw keeps an attribute whose meaning is not known.
func (r RoutingRecord) raw(d *netlink.AttributeDecoder) {
	r[fmt.Sprintf("attribute %d", d.Type())] = json.RawMessage(fmt.Sprintf(`"%x"`, d.Bytes()))
}

// address keeps an attribute that holds one address.
func (r RoutingRecord) address(name string, d *netlink.AttributeDecoder) {
	a, ok := netip.AddrFromSlice(d.Bytes())
	if !ok {
		r.raw(d)
		return
	}
	r[name] = json.RawMessage(strconv.Quote(a.String()))
}

func (r RoutingRecord) ruleAttr(d *netlink.AttributeDecoder) {
	switch d.Type() {
	case unix.FRA_TABLE:
		r["table"] = quoted(d.Uint32())
	case unix.FRA_PRIORITY:
		r[PriorityField] = number(d.Uint32())
	case unix.FRA_PROTOCOL:
		r["protocol"] = quoted(uint32(d.Uint8()))
	case unix.FRA_IIFNAME:
		r["iif"] = json.RawMessage(strconv.Quote(d.String()))
	case unix.FRA_OIFNAME:
		r["oif"] = json.RawMessage(strconv.Quote(d.String()))
	case unix.FRA_FWMARK:
		r["fwmark"] = json.RawMessage(fmt.Sprintf(`"%#x"`, d.Uint32()))
	case unix.FRA_FWMASK:
		if mask := d.Uint32(); mask != math.MaxUint32 {
			r["fwmask"] = json.RawMessage(fmt.Sprintf(`"%#x"`, mask))
		}
	case unix.FRA_GOTO:
		r["goto"] = number(d.Uint32())
	case unix.FRA_SUPPRESS_PREFIXLEN:
		if n := d.Uint32(); n != math.MaxUint32 {
			r["suppress_prefixlength"] = number(n)
		}
	default:
		r.raw(d)
	}
}

func (r RoutingRecord) routeAttr(d *netlink.AttributeDecoder) {
	switch d.Type() {
	case unix.RTA_TABLE:
		r["table"] = quoted(d.Uint32())
	case unix.RTA_PRIORITY:
		r["metric"] = number(d.Uint32())
	case unix.RTA_OIF:
		idx := d.Uint32()
		if idx == 1 {
			r["dev"] = json.RawMessage(`"lo"`)
		} else {
			r["dev"] = number(idx)
		}
	case unix.RTA_GATEWAY:
		r.address("gateway", d)
	case unix.RTA_PREFSRC:
		r.address("prefsrc", d)
	case unix.RTA_PREF:
		pref := d.Uint8()
		r["pref"] = quoted(uint32(pref))
		if pref == 0 {
			r["pref"] = json.RawMessage(`"medium"`)
		}
	case unix.RTA_CACHEINFO: // Volatile usage statistics.
	default:
		r.raw(d)
	}
}

// Table returns the routing table. It is zero for a rule without one.
func (r RoutingRecord) Table() (uint32, error) {
	const defaultTable, mainTable, localTable = 253, 254, 255
	switch r.Field("table") {
	case "":
		return 0, nil
	case "local":
		return localTable, nil
	case "main":
		return mainTable, nil
	case "default":
		return defaultTable, nil
	}
	return r.Number("table")
}

// Mark returns the value and mask that a policy rule selects. After an
// error the mask is still valid unless it is zero.
func (r RoutingRecord) Mark() (uint32, uint32, error) {
	mask := uint32(math.MaxUint32)
	if r["fwmask"] != nil {
		var err error
		if mask, err = r.Number("fwmask"); err != nil {
			return 0, 0, err
		}
	}
	value, err := r.Number("fwmark")
	return value, mask, err
}
