//go:build linux && !android

package sourcereturn

import (
	"context"
	"fmt"
	"slices"

	"github.com/djylb/sourcereturn/netown"

	"golang.org/x/sys/unix"
)

func (h *linuxSourceHost) clearMarks(ctx context.Context, verified bool) error {
	c := h.state.Config
	for _, v6 := range []bool{false, true} {
		if !hasFamily(c.DedicatedTCP, v6) {
			continue
		}
		for _, write := range []bool{true, false} {
			err := netown.VisitFlows(ctx, v6, c.MarkBit, func(f netown.Flow) error {
				if !ownedFlow(f, c) || f.Mark&c.MarkBit == 0 {
					return nil
				}
				if !verified || !write {
					return fmt.Errorf("%w: retaining tracked marks and pending cleanup", ErrConflict)
				}
				return f.ClearMark(ctx, c.MarkBit)
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func ownedFlow(f netown.Flow, c Config) bool {
	return f.Protocol == unix.IPPROTO_TCP && f.Zone == 0 && slices.Contains(c.DedicatedTCP, f.Target)
}

func (u *inventory) tracked(ctx context.Context, c Config, active bool) error {
	for _, v6 := range []bool{false, true} {
		bits := []uint32{0}
		if active {
			bits[0] = c.MarkBit
			if c.LANMark != 0 {
				bits = append(bits, c.LANMark)
			}
		}
		for _, bit := range bits {
			err := netown.VisitFlows(ctx, v6, bit, func(f netown.Flow) error {
				mask := f.Mark
				if active && ownedFlow(f, c) {
					mask &^= c.MarkBit
				}
				if mask != 0 {
					u.UseMask(mask, fmt.Sprintf("conntrack %s mark %#x", netown.FamilyArg(v6), f.Mark))
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}
