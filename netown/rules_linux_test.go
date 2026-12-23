//go:build linux && !android

package netown

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestVisitRules(t *testing.T) {
	const raw = `table inet one { # handle 3
	chain first { # handle 1
		type filter hook input priority 0; policy accept;
		accept # handle 7
	}
}
table ip te"t { # handle 4
}
`
	var got []string
	VisitRules(raw, func(l RuleLine) {
		if l.Handle != 0 {
			got = append(got, l.Family+" "+l.String())
		}
	})
	if want := []string{"inet nft table one chain  handle 3", "inet nft table one chain first handle 1", "inet nft table one chain first handle 7", "ip nft table ? chain  handle 4"}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestVisitSavedRules(t *testing.T) {
	var got []string
	VisitSavedRules("*mangle\n:OUTPUT ACCEPT\n-A OUTPUT -j MARK --set-mark 1\nCOMMIT\n", "tool", func(l RuleLine) { got = append(got, l.String()) })
	const outside = "tool table mangle chain ?"
	if want := []string{outside, outside, "tool table mangle chain output", outside}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestFlowIdentity(t *testing.T) {
	if _, err := DecodeFlow([]byte{0, 0, 0, 0, 1}); err == nil {
		t.Fatal("truncated connection record")
	}
	encode := func(id bool) []byte {
		a := netlink.NewAttributeEncoder()
		a.ByteOrder = binary.BigEndian
		a.Nested(ctOriginal, func(tuple *netlink.AttributeEncoder) error {
			tuple.Nested(tupleIP, func(ip *netlink.AttributeEncoder) error {
				ip.Bytes(ipSource4, []byte{192, 0, 2, 1})
				ip.Bytes(ipDest4, []byte{192, 0, 2, 2})
				return nil
			})
			tuple.Nested(tupleProto, func(p *netlink.AttributeEncoder) error {
				p.ByteOrder = binary.BigEndian
				p.Uint8(protoNumber, unix.IPPROTO_UDP)
				p.Uint16(protoSource, 1000)
				p.Uint16(protoDest, 53)
				return nil
			})
			return nil
		})
		a.Uint16(ctZone, 9)
		a.Uint32(ctMark, 6)
		if id {
			a.Uint32(ctID, 77)
		}
		b, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return append(make([]byte, nfHeaderSize), b...)
	}
	f, err := DecodeFlow(encode(true))
	if err != nil || f.Source.String() != "192.0.2.1:1000" || f.Target.String() != "192.0.2.2:53" || f.Zone != 9 || f.Mark != 6 || f.Protocol != unix.IPPROTO_UDP {
		t.Fatal(f, err)
	}
	// Without the kernel's identity another connection could be hit.
	if f, err = DecodeFlow(encode(false)); err != nil {
		t.Fatal(err)
	}
	if err = f.Delete(context.Background()); !errors.Is(err, unix.EPROTO) {
		t.Fatal(err)
	}
}
