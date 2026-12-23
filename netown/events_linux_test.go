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
		err := ListenEvents(ctx, first, ch, time.Second, func() EventSocket {
			opens++
			if opens == 1 {
				return nil
			}
			return next
		})
		synctest.Wait()
		if err != nil || reads != 2 || opens != 2 || !first.closed || !next.closed {
			t.Fatal(err, reads, opens, first.closed, next.closed)
		}
	})
}

func TestEventFilter(t *testing.T) {
	vm, err := bpf.NewVM(EventFilter())
	if err != nil {
		t.Fatal(err)
	}
	for op, wake := range map[uint16]bool{unix.NFT_MSG_DELSETELEM: false, unix.NFT_MSG_NEWSETELEM: false, unix.NFT_MSG_NEWGEN: false, unix.NFT_MSG_DELSET: true, unix.NFT_MSG_DELRULE: true} {
		data := make([]byte, unix.NLMSG_HDRLEN)
		binary.NativeEndian.PutUint16(data[4:], unix.NFNL_SUBSYS_NFTABLES<<8|op)
		if n, e := vm.Run(data); e != nil || (n != 0) != wake {
			t.Fatal(op, n, e)
		}
	}
}
