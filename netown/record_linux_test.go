//go:build linux && !android

package netown

import (
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

type routingAttr struct {
	typ  uint16
	data []byte
}

func routingMessage(t *testing.T, header [8]byte, flags uint32, attrs ...routingAttr) []byte {
	t.Helper()
	a := netlink.NewAttributeEncoder()
	for _, attr := range attrs {
		a.Bytes(attr.typ, attr.data)
	}
	data, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return append(binary.NativeEndian.AppendUint32(header[:], flags), data...)
}

func word(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func recordText(t *testing.T, b []byte, list Listing) string {
	t.Helper()
	r, err := decodeRouting(b, list)
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// The text is in the journals of callers and must stay as it is.
func TestRecordFormat(t *testing.T) {
	route := routingMessage(t, [8]byte{unix.AF_INET, 0, 0, 0, 0, unix.RTPROT_STATIC, unix.RT_SCOPE_HOST, unix.RTN_LOCAL}, 0,
		routingAttr{unix.RTA_TABLE, word(10001)}, routingAttr{unix.RTA_PRIORITY, word(7)}, routingAttr{unix.RTA_OIF, word(1)})
	if got, want := recordText(t, route, Routes), `{"dev":"lo","dst":"default","flags":[],"metric":7,"protocol":"4","scope":"254","table":"10001","type":"2"}`; got != want {
		t.Error(got)
	}
	rule := routingMessage(t, [8]byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, unix.FR_ACT_TO_TBL}, 0,
		routingAttr{unix.FRA_TABLE, word(10001)}, routingAttr{unix.FRA_SUPPRESS_PREFIXLEN, word(^uint32(0))}, routingAttr{unix.FRA_PRIORITY, word(200)},
		routingAttr{unix.FRA_FWMARK, word(4)}, routingAttr{unix.FRA_FWMASK, word(4)}, routingAttr{unix.FRA_PROTOCOL, []byte{128}})
	if got, want := recordText(t, rule, Rules), `{"fwmark":"0x4","fwmask":"0x4","priority":200,"protocol":"128","src":"all","table":"10001"}`; got != want {
		t.Error(got)
	}
}

// Every difference between two objects is one between their records.
func TestRecordsKeepDifferences(t *testing.T) {
	header := [8]byte{unix.AF_INET, 24, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_STATIC, 0, unix.RTN_UNICAST}
	gateway := routingAttr{unix.RTA_GATEWAY, []byte{192, 0, 2, 1}}
	dst := routingAttr{unix.RTA_DST, []byte{198, 51, 100, 0}}
	oif := routingAttr{unix.RTA_OIF, word(5)}
	wide, tos := header, header
	wide[1], tos[3] = 16, 8
	expectDifferent(t, Routes, map[string][]byte{
		"base":        routingMessage(t, header, 0, dst, gateway, oif),
		"destination": routingMessage(t, header, 0, routingAttr{unix.RTA_DST, []byte{198, 51, 101, 0}}, gateway, oif),
		"length":      routingMessage(t, wide, 0, dst, gateway, oif),
		"tos":         routingMessage(t, tos, 0, dst, gateway, oif),
		"gateway":     routingMessage(t, header, 0, dst, routingAttr{unix.RTA_GATEWAY, []byte{192, 0, 2, 2}}, oif),
		"no gateway":  routingMessage(t, header, 0, dst, oif),
		"device":      routingMessage(t, header, 0, dst, gateway, routingAttr{unix.RTA_OIF, word(6)}),
		"source":      routingMessage(t, header, 0, dst, gateway, oif, routingAttr{unix.RTA_PREFSRC, []byte{192, 0, 2, 9}}),
		"onlink":      routingMessage(t, header, unix.RTNH_F_ONLINK, dst, gateway, oif),
		"unknown 1":   routingMessage(t, header, 0, dst, gateway, oif, routingAttr{200, []byte{1}}),
		"unknown 2":   routingMessage(t, header, 0, dst, gateway, oif, routingAttr{200, []byte{2}}),
		"unknown 3":   routingMessage(t, header, 0, dst, gateway, oif, routingAttr{201, []byte{1}}),
	})
	if a, b := routingMessage(t, header, 0, dst), routingMessage(t, header, unix.RTNH_F_LINKDOWN, dst); recordText(t, a, Routes) != recordText(t, b, Routes) {
		t.Error("the state of the link counts")
	}
	rule := [8]byte{unix.AF_INET, 0, 24, 0, 0, 0, 0, unix.FR_ACT_TO_TBL}
	to, prohibit := rule, rule
	to[1], to[2] = 24, 0
	prohibit[7] = unix.FR_ACT_PROHIBIT
	network := []byte{198, 51, 100, 0}
	from := routingAttr{unix.FRA_SRC, network}
	table := routingAttr{unix.FRA_TABLE, word(300)}
	expectDifferent(t, Rules, map[string][]byte{
		"from":       routingMessage(t, rule, 0, from, table),
		"other from": routingMessage(t, rule, 0, routingAttr{unix.FRA_SRC, []byte{198, 51, 101, 0}}, table),
		"to":         routingMessage(t, to, 0, routingAttr{unix.FRA_DST, network}, table),
		"not":        routingMessage(t, rule, unix.FIB_RULE_INVERT, from, table),
		"prohibit":   routingMessage(t, prohibit, 0, from, table),
		"suppress":   routingMessage(t, rule, 0, from, table, routingAttr{unix.FRA_SUPPRESS_PREFIXLEN, word(0)}),
		"output":     routingMessage(t, rule, 0, from, table, routingAttr{unix.FRA_OIFNAME, []byte("eth0\x00")}),
		"users":      routingMessage(t, rule, 0, from, table, routingAttr{unix.FRA_UID_RANGE, []byte{1, 0, 0, 0, 2, 0, 0, 0}}),
	})
}

func expectDifferent(t *testing.T, list Listing, messages map[string][]byte) {
	t.Helper()
	seen := make(map[string]string)
	for name, b := range messages {
		text := recordText(t, b, list)
		if other := seen[text]; other != "" {
			t.Errorf("%s and %s are both %s", name, other, text)
		}
		seen[text] = name
	}
}
