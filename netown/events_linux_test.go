//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type eventFixture struct {
	read   func() error
	closed bool
}

func (f *eventFixture) Receive() ([]netlink.Message, error) { return nil, f.read() }
func (f *eventFixture) Close() error                        { f.closed = true; return nil }

func TestEventRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ch := make(chan struct{}, 1)
		reads, opens := 0, 0
		first := &eventFixture{read: func() error {
			reads++
			if reads == 1 {
				return unix.ENOBUFS
			}
			if len(ch) != 1 {
				t.Error("overflow did not request readback")
			}
			return unix.EIO
		}}
		next := &eventFixture{read: func() error { cancel(); return net.ErrClosed }}
		err := ListenEvents(ctx, first, ch, time.Second, func() (EventSocket, error) {
			opens++
			if opens == 1 {
				return nil, unix.EPERM
			}
			return next, nil
		})
		synctest.Wait()
		if err != nil || reads != 2 || opens != 2 || !first.closed || !next.closed {
			t.Fatal(err, reads, opens, first.closed, next.closed)
		}
	})
}

func TestEventFilter(t *testing.T) {
	const nft = unix.NFNL_SUBSYS_NFTABLES << 8
	for kind, types := range map[EventKind]map[uint16]bool{
		FirewallEvents: {nft | unix.NFT_MSG_DELSETELEM: false, nft | unix.NFT_MSG_NEWSETELEM: false, nft | unix.NFT_MSG_NEWGEN: false, nft | unix.NFT_MSG_DELSET: true, nft | unix.NFT_MSG_DELRULE: true},
		RoutingEvents:  {unix.RTM_NEWADDR: false, unix.RTM_NEWROUTE: false, unix.RTM_NEWRULE: false, unix.RTM_DELADDR: true, unix.RTM_DELROUTE: true, unix.RTM_DELRULE: true, unix.RTM_DELLINK: true},
	} {
		vm, err := bpf.NewVM(kind.filter())
		if err != nil {
			t.Fatal(err)
		}
		for op, wake := range types {
			data := make([]byte, unix.NLMSG_HDRLEN)
			binary.NativeEndian.PutUint16(data[4:], op)
			if n, e := vm.Run(data); e != nil || (n != 0) != wake {
				t.Fatal(kind, op, n, e)
			}
			if got := removal(netlink.Message{Header: netlink.Header{Type: netlink.HeaderType(op)}}); got != wake {
				t.Fatal(kind, op, got)
			}
		}
	}
	link := netlink.Message{Header: netlink.Header{Type: unix.RTM_NEWLINK}, Data: make([]byte, unix.SizeofIfInfomsg)}
	if !removal(link) {
		t.Fatal("the routes of a link that is down are gone")
	}
	binary.NativeEndian.PutUint32(link.Data[8:], unix.IFF_UP)
	if removal(link) {
		t.Fatal("link up")
	}
}
