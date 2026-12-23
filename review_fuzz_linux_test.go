//go:build linux && !android

package sourcereturn

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/djylb/sourcereturn/netown"
)

// Valid rule metadata must not alter the resource reservation of its rule.
func FuzzReviewFirewallCommentSemantics(f *testing.F) {
	f.Add("route selection note", uint8(0))
	f.Add("document mark handling here", uint8(7))
	f.Add(`document "old" dnat handling here`, uint8(31))
	f.Fuzz(func(t *testing.T, comment string, shift uint8) {
		if len(comment) > 2048 {
			t.Skip()
		}
		bit := uint32(1) << (shift % 32)
		base := fmt.Sprintf("meta mark set meta mark | %#x", bit)
		u := newInventory(Reservations{})
		u.firewall(Config{}, netown.RuleLine{Text: base + " comment " + strconv.Quote(comment)})
		for i, owner := range u.Marks {
			if (owner != "") != (uint32(1)<<i == bit) {
				t.Fatalf("comment changed bit %d reservation", i)
			}
		}
	})
}
