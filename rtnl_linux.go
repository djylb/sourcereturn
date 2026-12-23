//go:build linux && !android

package sourcereturn

import (
	"context"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/djylb/sourcereturn/netown"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func (p *ipSourceObjects) routeMessage(i int, device string, add bool) (netlink.Message, error) {
	var m netlink.Message
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = netown.FamilyID(isV6(i))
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
		if _, err = netown.Exchange(ctx, unix.NETLINK_ROUTE, msg); err != nil {
			return netown.Diagnostic(objectName(i), err)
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
