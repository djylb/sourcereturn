//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func openNetlink(ctx context.Context, proto int) (*netlink.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := netlink.Dial(proto, nil)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(commandTimeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err = c.SetDeadline(deadline); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}
func exchange(ctx context.Context, proto int, m netlink.Message) ([]netlink.Message, error) {
	c, err := openNetlink(ctx, proto)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	replies, err := c.Execute(m)
	if err != nil {
		return nil, err
	}
	for _, r := range replies {
		if r.Header.Flags&netlink.DumpInterrupted != 0 {
			return nil, unix.EINTR
		}
	}
	return replies, nil
}

func familyID(v6 bool) byte {
	if v6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

func ipRecords(ctx context.Context, family string, kind int) ([]ipRecord, error) {
	typ := netlink.HeaderType(unix.RTM_GETROUTE)
	if kind == returnRule {
		typ = unix.RTM_GETRULE
	}
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = familyID(family == "-6")
	rows, err := exchange(ctx, unix.NETLINK_ROUTE, netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request | netlink.Dump}, Data: header})
	if err != nil {
		return nil, err
	}
	out := make([]ipRecord, 0, len(rows))
	for _, row := range rows {
		rec, e := decodeRouting(row.Data, kind)
		if e != nil {
			return nil, e
		}
		out = append(out, rec)
	}
	return out, nil
}

func number(v uint32) json.RawMessage { return json.RawMessage(strconv.FormatUint(uint64(v), 10)) }
func quoted(v uint32) json.RawMessage { return json.RawMessage(fmt.Sprintf("%q", number(v))) }

// Keep the persisted numeric record format. Unknown attributes must make
// an otherwise identical private object fail ownership verification.
func decodeRouting(b []byte, kind int) (ipRecord, error) {
	if len(b) < unix.SizeofRtMsg {
		return nil, unix.EPROTO
	}
	d, err := netlink.NewAttributeDecoder(b[unix.SizeofRtMsg:])
	if err != nil {
		return nil, err
	}
	r := ipRecord{"table": quoted(uint32(b[4]))}
	flags := binary.NativeEndian.Uint32(b[8:])
	if kind == returnRule {
		flags &^= unix.FIB_RULE_IIF_DETACHED
		if b[7] != unix.FR_ACT_TO_TBL || b[5] != 0 || b[6] != 0 || flags != 0 {
			r["not"] = number(flags)
		}
		r["src"] = json.RawMessage(`"all"`)
		r[priorityField] = number(0)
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

func (r ipRecord) ruleAttr(d *netlink.AttributeDecoder) {
	switch d.Type() {
	case unix.FRA_TABLE:
		r["table"] = quoted(d.Uint32())
	case unix.FRA_PRIORITY:
		r[priorityField] = number(d.Uint32())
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

func (r ipRecord) routeAttr(d *netlink.AttributeDecoder) {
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

func (p *ipSourceObjects) routeMessage(i int, device string, add bool) (netlink.Message, error) {
	var m netlink.Message
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = familyID(isV6(i))
	if p.cfg.Table <= math.MaxUint8 {
		b[4] = byte(p.cfg.Table)
	}
	a := netlink.NewAttributeEncoder()
	m.Header.Flags = netlink.Request | netlink.Acknowledge
	if add {
		m.Header.Flags |= netlink.Create | netlink.Excl
	}
	if i == returnRoute || i == returnRoute6 {
		if err := p.encodeRoute(&m, a, b, i, add); err != nil {
			return m, err
		}
	} else {
		p.encodeRule(&m, a, b, i, device, add)
	}
	data, err := a.Encode()
	m.Data = slices.Concat(b, data)
	return m, err
}

func (p *ipSourceObjects) interfaces(i int) []string {
	if i < returnLAN {
		if len(p.cfg.Forwarded) > 0 && (i == returnRule || i == returnRule6) {
			return []string{"lo"}
		}
		return []string{""}
	}
	var names []string
	for _, f := range p.cfg.Forwarded {
		if hasFamily(f.TCP, isV6(i)) || hasFamily(f.UDP, isV6(i)) {
			names = append(names, f.Interface)
		}
	}
	return names
}

func (p *ipSourceObjects) changeRouting(ctx context.Context, i int, add bool, snapshot string) error {
	for _, name := range p.interfaces(i) {
		if i >= returnLAN && add == strings.Contains(snapshot, `"iif":"`+name+`"`) {
			continue
		}
		msg, err := p.routeMessage(i, name, add)
		if err != nil {
			return err
		}
		if _, err = exchange(ctx, unix.NETLINK_ROUTE, msg); err != nil {
			return diagnostic(objectName(i), err)
		}
		p.acknowledge()
	}
	return nil
}

func (p *ipSourceObjects) encodeRoute(m *netlink.Message, a *netlink.AttributeEncoder, b []byte, i int, add bool) error {
	m.Header.Type = unix.RTM_DELROUTE
	if add {
		m.Header.Type = unix.RTM_NEWROUTE
	}
	b[5], b[6], b[7] = unix.RTPROT_STATIC, unix.RT_SCOPE_HOST, unix.RTN_LOCAL
	if i == returnRoute6 {
		b[6] = unix.RT_SCOPE_UNIVERSE
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil || lo.Index != 1 {
		return unix.ENODEV
	}
	metric, _ := strconv.ParseUint(p.token[:8], 16, 32)
	a.Uint32(unix.RTA_TABLE, p.cfg.Table)
	a.Uint32(unix.RTA_OIF, 1)
	a.Uint32(unix.RTA_PRIORITY, uint32(metric)|1)
	return nil
}

func (p *ipSourceObjects) encodeRule(m *netlink.Message, a *netlink.AttributeEncoder, b []byte, i int, device string, add bool) {
	m.Header.Type = unix.RTM_DELRULE
	if add {
		m.Header.Type = unix.RTM_NEWRULE
	}
	b[7] = unix.FR_ACT_TO_TBL
	mask, mark := p.cfg.MarkBit, p.cfg.MarkBit
	if i >= returnLAN {
		mask, mark = math.MaxUint32, p.cfg.lanMark()
	}
	a.Uint32(unix.FRA_TABLE, p.cfg.Table)
	a.Uint32(unix.FRA_PRIORITY, p.cfg.Priority)
	a.Uint32(unix.FRA_FWMARK, mark)
	a.Uint32(unix.FRA_FWMASK, mask)
	a.Uint8(unix.FRA_PROTOCOL, p.ownerProtocol())
	if device != "" {
		a.String(unix.FRA_IIFNAME, device)
	}
}
