//go:build linux && !android

package sourcereturn

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	repairWindow  = time.Minute
	repairLimit   = 3
	mergeInterval = 100 * time.Millisecond
	tableWord     = "table"
)

// A single queued edge wakes the reader. The periodic readback also
// covers lost notifications, legacy tables and routing changes.
func (s *Dialer) notifications() <-chan struct{} {
	if s.cfg.Firewall != "" {
		return nil
	}
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)})
	if err != nil {
		return nil
	}
	ch := make(chan struct{}, 1)
	err = s.scope.Go("firewall events", func(ctx context.Context) error {
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer func() {
			if stop() {
				_ = c.Close()
			}
		}()
		for ctx.Err() == nil {
			msgs, e := c.Receive()
			if e != nil {
				return nil
			}
			for _, m := range msgs {
				switch uint16(m.Header.Type) & 0xff {
				case unix.NFT_MSG_DELTABLE, unix.NFT_MSG_DELCHAIN, unix.NFT_MSG_DELRULE, unix.NFT_MSG_DELSET:
					select {
					case ch <- struct{}{}:
					default:
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		_ = c.Close()
		return nil
	}
	return ch
}

func (s *Dialer) watch(ctx context.Context, notices <-chan struct{}) error {
	tick := time.NewTicker(s.cfg.CheckInterval)
	defer tick.Stop()
	timer := time.NewTimer(mergeInterval)
	defer timer.Stop()
	timer.Stop()
	var edge <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-notices:
			if edge == nil {
				timer.Reset(mergeInterval)
				edge = timer.C
			}
			continue
		case <-tick.C:
		case <-edge:
		}
		timer.Stop()
		edge = nil
		restored, err := s.host.check(ctx)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case err != nil:
			s.withdraw(ctx, err)
			slog.Error("sourcereturn stopped", "error", s.Err())
			return nil
		case restored:
			slog.Warn("sourcereturn restored missing owned objects")
		}
	}
}

// A process ID is unavailable from the readback. Name the affected
// reservation and any displaced jump rather than guessing its writer.
func (h *linuxSourceHost) allowRepair(now time.Time, object string) error {
	if now.Sub(h.repairs[0]) < repairWindow {
		return conflict(ErrReloadLimit, fmt.Sprintf("%s changed more than %d times in %v", object, repairLimit, repairWindow))
	}
	copy(h.repairs[:], h.repairs[1:])
	h.repairs[repairLimit-1] = now
	return nil
}

func (h *linuxSourceHost) repair(ctx context.Context, current sourceInspection) (bool, error) {
	j := &h.state
	if current.conflict != nil {
		return false, current.conflict
	}
	name := h.plan().name()
	if j.Config.Firewall != "" {
		name = "iptables " + j.Config.Firewall + " jumps for " + j.Token[:16]
	}
	flushed := flushedTable(j.Owned[returnNFT], current.objects[returnNFT])
	missing := current.partial || flushed
	for i, obj := range j.objects() {
		if obj != "" && current.objects[i] == "" {
			missing = true
			if i != returnNFT {
				name = objectName(i)
			}
		}
	}
	if j.Guard.Token != "" && (current.guard == "" || flushedTable(j.Guard.Snapshot, current.guard)) {
		name = guardName
		missing = true
	}
	if missing {
		if err := h.allowRepair(time.Now(), name); err != nil {
			return false, err
		}
	}
	if flushed {
		if err := h.driver.remove(ctx, returnNFT, current.objects[returnNFT]); err != nil {
			return false, err
		}
		current.objects[returnNFT] = ""
	}
	fixed, err := h.ensureGuard(ctx)
	if err != nil {
		return false, err
	}
	repaired, err := h.installObserved(ctx, current)
	return fixed || repaired, err
}

// Flush removes the rules but retains the table, owner comment, sets,
// chains and handles. A single extra rule or changed handle is foreign.
func flushedTable(old, current string) bool {
	if old == "" || current == "" || old == current {
		return false
	}
	var skeleton strings.Builder
	for line := range strings.Lines(old) {
		if strings.Contains(line, "# handle ") {
			switch strings.Fields(line)[0] {
			case tableWord, "chain", setWord:
			default:
				continue
			}
		}
		skeleton.WriteString(line)
	}
	return skeleton.String() == current
}
