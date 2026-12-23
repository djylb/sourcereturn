//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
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

// RoutingRecord holds the attributes of a route or policy rule with the names and
// numeric values that ip -N -j prints.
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

// Records lists the routes or the policy rules of all tables.
func Records(ctx context.Context, v6 bool, list Listing) ([]RoutingRecord, error) {
	typ := netlink.HeaderType(unix.RTM_GETROUTE)
	if list == Rules {
		typ = unix.RTM_GETRULE
	}
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = FamilyID(v6)
	rows, err := Exchange(ctx, unix.NETLINK_ROUTE, netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request | netlink.Dump}, Data: header})
	if err != nil {
		return nil, err
	}
	out := make([]RoutingRecord, 0, len(rows))
	for _, row := range rows {
		rec, e := DecodeRouting(row.Data, list)
		if e != nil {
			return nil, e
		}
		out = append(out, rec)
	}
	return out, nil
}

func number(v uint32) json.RawMessage { return json.RawMessage(strconv.FormatUint(uint64(v), 10)) }

func quoted(v uint32) json.RawMessage { return json.RawMessage(fmt.Sprintf("%q", number(v))) }

// DecodeRouting keeps the persisted numeric record format. Unknown attributes must make
// an otherwise identical private object fail ownership verification.
func DecodeRouting(b []byte, list Listing) (RoutingRecord, error) {
	if len(b) < unix.SizeofRtMsg {
		return nil, unix.EPROTO
	}
	d, err := netlink.NewAttributeDecoder(b[unix.SizeofRtMsg:])
	if err != nil {
		return nil, err
	}
	r := RoutingRecord{"table": quoted(uint32(b[4]))}
	flags := binary.NativeEndian.Uint32(b[8:])
	if list == Rules {
		flags &^= unix.FIB_RULE_IIF_DETACHED
		if b[7] != unix.FR_ACT_TO_TBL || b[5] != 0 || b[6] != 0 || flags != 0 {
			r["not"] = number(flags)
		}
		r["src"] = json.RawMessage(`"all"`)
		r[PriorityField] = number(0)
		for d.Next() {
			r.ruleAttr(d)
		}
	} else {
		r["type"] = quoted(uint32(b[7]))
		r["protocol"] = quoted(uint32(b[5]))
		r["flags"] = json.RawMessage("[]")
		r["dst"] = json.RawMessage(`"default"`)
		if b[6] != 0 {
			r["scope"] = quoted(uint32(b[6]))
		}
		for d.Next() {
			r.routeAttr(d)
		}
	}
	if b[1] != 0 || b[2] != 0 || b[3] != 0 || flags != 0 {
		r["extra"] = number(1)
	}
	return r, d.Err()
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
	case unix.FRA_FWMARK:
		r["fwmark"] = json.RawMessage(fmt.Sprintf(`"%#x"`, d.Uint32()))
	case unix.FRA_FWMASK:
		if mask := d.Uint32(); mask != math.MaxUint32 {
			r["fwmask"] = json.RawMessage(fmt.Sprintf(`"%#x"`, mask))
		}
	case unix.FRA_SUPPRESS_PREFIXLEN:
		if d.Uint32() != math.MaxUint32 {
			r["extra"] = number(1)
		}
	default:
		r["extra"] = number(1)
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
	case unix.RTA_PREF:
		if d.Uint8() == 0 {
			r["pref"] = json.RawMessage(`"medium"`)
		}
	case unix.RTA_CACHEINFO: // Volatile usage statistics.
	default:
		r["extra"] = number(1)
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
