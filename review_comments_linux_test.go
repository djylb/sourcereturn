//go:build linux && !android

package sourcereturn

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/djylb/sourcereturn/netown"
)

func TestReviewFirewallCommentsDoNotClaimResources(t *testing.T) {
	cfg := Config{DedicatedTCP: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8080")}}
	for _, tt := range []struct {
		name, line string
		legacy     bool
	}{
		{"nft mark comment", `counter accept comment "document mark handling here"`, false},
		{"nft dnat comment", `counter accept comment "document dnat handling here"`, false},
		{"nft single word", `counter accept comment mark`, false},
		{"iptables mark comment", `-A OUTPUT -m comment --comment "document mark handling here" -j ACCEPT`, true},
		{"iptables dnat comment", `-A OUTPUT -m comment --comment "document dnat handling here" -j ACCEPT`, true},
		{"iptables single word", `-A OUTPUT -m comment --comment mark -j ACCEPT`, true},
		{"escaped comment", `counter accept comment "document \"old\" mark handling here"`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u := newInventory(Reservations{})
			u.firewall(cfg, netown.RuleLine{Text: tt.line, Saved: tt.legacy})
			if err := u.MarkError(1); err != nil {
				t.Errorf("comment claimed a mark bit: %v", err)
			}
			if err := u.targetConflict(cfg); err != nil {
				t.Errorf("comment claimed a dedicated endpoint: %v", err)
			}
		})
	}
}

func TestReviewFirewallCommentKeepsRealRule(t *testing.T) {
	cfg := Config{DedicatedTCP: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8080")}}
	for _, tt := range []struct {
		name, line string
		legacy     bool
	}{
		{"nft", `meta mark set meta mark | 0x4 comment "document mark handling here"`, false},
		{"iptables", `-A OUTPUT -m comment --comment "document mark handling here" -j MARK --or-mark 0x4`, true},
		{"iptables single word", `-A OUTPUT -m comment --comment dnat -j MARK --or-mark 0x4`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u := newInventory(Reservations{})
			u.firewall(cfg, netown.RuleLine{Text: tt.line, Saved: tt.legacy})
			if err := u.MarkError(4); !errors.Is(err, ErrMarkInUse) {
				t.Errorf("active mark operation was discarded: %v", err)
			}
			if err := u.MarkError(1); err != nil {
				t.Errorf("comment claimed an unrelated mark bit: %v", err)
			}
		})
	}
}

func BenchmarkReviewFirewallScan(b *testing.B) {
	for _, tt := range []struct{ name, line string }{
		{"plain", `meta mark set meta mark | 0x4`},
		{"comment", `meta mark set meta mark | 0x4 comment "document mark handling here"`},
	} {
		b.Run(tt.name, func(b *testing.B) {
			u := newInventory(Reservations{})
			b.ReportAllocs()
			for b.Loop() {
				u.firewall(Config{}, netown.RuleLine{Text: tt.line})
			}
		})
	}
}
