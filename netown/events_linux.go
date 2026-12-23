//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// EventSocket receives kernel notifications.
type EventSocket interface {
	Receive() ([]netlink.Message, error)
	Close() error
}

// EventKind selects the notifications of an [EventSocket].
type EventKind int

const (
	// FirewallEvents reports changes of the nftables rule set.
	FirewallEvents EventKind = iota
	// RoutingEvents reports changes of addresses, routes, policy rules and
	// links in both families. The kernel does not report the IPv4 routes
	// that vanish with a link.
	RoutingEvents
)

// churn lists the frequent message types that never remove an object.
func (k EventKind) churn() []uint16 {
	if k == RoutingEvents {
		return []uint16{unix.RTM_NEWADDR, unix.RTM_NEWROUTE, unix.RTM_NEWRULE}
	}
	const nft = unix.NFNL_SUBSYS_NFTABLES << 8
	return []uint16{nft | unix.NFT_MSG_NEWSETELEM, nft | unix.NFT_MSG_DELSETELEM, nft | unix.NFT_MSG_NEWGEN}
}

func (k EventKind) subscription() (int, uint32) {
	if k == FirewallEvents {
		return unix.NETLINK_NETFILTER, 1 << (unix.NFNLGRP_NFTABLES - 1)
	}
	var groups uint32
	for _, g := range []int{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV4_RULE,
		unix.RTNLGRP_IPV6_IFADDR, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV6_RULE} {
		groups |= 1 << (g - 1)
	}
	return unix.NETLINK_ROUTE, groups
}

// filter drops churn before it fills the socket receive queue. BPF
// loads network byte order, while nlmsg_type is a native-endian field.
func (k EventKind) filter() []bpf.Instruction {
	const typeOffset, typeWidth = 4, 2
	code := []bpf.Instruction{bpf.LoadAbsolute{Off: typeOffset, Size: typeWidth}}
	for _, op := range k.churn() {
		id := binary.NativeEndian.AppendUint16(nil, op)
		code = append(code, bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(binary.BigEndian.Uint16(id)), SkipFalse: 1}, bpf.RetConstant{Val: 0})
	}
	return append(code, bpf.RetConstant{Val: math.MaxUint32})
}

// removal reports whether a notification can mean that an object is gone.
func removal(m netlink.Message) bool {
	const nft = unix.NFNL_SUBSYS_NFTABLES << 8
	switch uint16(m.Header.Type) {
	case nft | unix.NFT_MSG_DELTABLE, nft | unix.NFT_MSG_DELCHAIN, nft | unix.NFT_MSG_DELRULE, nft | unix.NFT_MSG_DELSET,
		unix.RTM_DELADDR, unix.RTM_DELROUTE, unix.RTM_DELRULE, unix.RTM_DELLINK:
		return true
	case unix.RTM_NEWLINK:
		const flagsOffset = 8
		return len(m.Data) >= unix.SizeofIfInfomsg && binary.NativeEndian.Uint32(m.Data[flagsOffset:])&unix.IFF_UP == 0
	}
	return false
}

// OpenEvents subscribes to one kind of notifications.
func OpenEvents(kind EventKind) (EventSocket, error) {
	proto, groups := kind.subscription()
	c, err := netlink.Dial(proto, &netlink.Config{Groups: groups})
	if err != nil {
		return nil, Diagnostic("change notifications", err)
	}
	if filter, e := bpf.Assemble(kind.filter()); e == nil {
		// Restricted hosts can still filter notifications in userspace.
		if e = c.SetBPF(filter); e != nil {
			slog.Debug("event filter unavailable", "error", e)
		}
	}
	return c, nil
}

// RequestCheck fills a channel of capacity one.
func RequestCheck(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func receiveEvents(ctx context.Context, c EventSocket, ch chan<- struct{}) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer func() {
		if stop() {
			_ = c.Close()
		}
	}()
	for ctx.Err() == nil {
		msgs, err := c.Receive()
		if err != nil {
			RequestCheck(ch)
			if errors.Is(err, unix.ENOBUFS) {
				continue
			}
			return
		}
		if slices.ContainsFunc(msgs, removal) {
			RequestCheck(ch)
		}
	}
}

// ListenEvents requests a check after each removal that c reports and after
// each gap in coverage. When c is nil or fails it opens the socket again
// after the delay, until ctx ends.
func ListenEvents(ctx context.Context, c EventSocket, ch chan<- struct{}, delay time.Duration, open func() (EventSocket, error)) error {
	for {
		if c != nil {
			receiveEvents(ctx, c, ch)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		var err error
		if c, err = open(); err != nil {
			c = nil
			slog.Debug("change notifications unavailable", "error", err)
			continue
		}
		RequestCheck(ch)
	}
}
