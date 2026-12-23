//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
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

// EventFilter drops churn before it fills the socket receive queue. BPF
// loads network byte order, while nlmsg_type is a native-endian field.
func EventFilter() []bpf.Instruction {
	const typeOffset, typeWidth = 4, 2
	code := []bpf.Instruction{bpf.LoadAbsolute{Off: typeOffset, Size: typeWidth}}
	for _, op := range []uint16{unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM, unix.NFT_MSG_NEWGEN} {
		id := binary.NativeEndian.AppendUint16(nil, unix.NFNL_SUBSYS_NFTABLES<<8|op)
		code = append(code, bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(binary.BigEndian.Uint16(id)), SkipFalse: 1}, bpf.RetConstant{Val: 0})
	}
	return append(code, bpf.RetConstant{Val: math.MaxUint32})
}

// OpenEvents subscribes to changes of the nftables rule set. It returns
// nil when the kernel refuses.
func OpenEvents() EventSocket {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)})
	if err != nil {
		return nil
	}
	if filter, e := bpf.Assemble(EventFilter()); e == nil {
		// Restricted hosts can still filter notifications in userspace.
		if e = c.SetBPF(filter); e != nil {
			slog.Debug("firewall event filter unavailable", "error", e)
		}
	}
	return c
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
		for _, m := range msgs {
			switch uint16(m.Header.Type) & 0xff {
			case unix.NFT_MSG_DELTABLE, unix.NFT_MSG_DELCHAIN, unix.NFT_MSG_DELRULE, unix.NFT_MSG_DELSET:
				RequestCheck(ch)
			}
		}
	}
}

// ListenEvents requests a check after each removal on the host and after
// each gap in coverage. It opens the socket again after the delay.
func ListenEvents(ctx context.Context, c EventSocket, ch chan<- struct{}, delay time.Duration, open func() EventSocket) error {
	for {
		if c != nil {
			receiveEvents(ctx, c, ch)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
			c = open()
			if c != nil {
				RequestCheck(ch)
			}
		}
	}
}
