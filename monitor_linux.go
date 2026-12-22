//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	repairWindow  = time.Minute
	repairLimit   = 5
	mergeInterval = time.Second
	maxMerge      = 5 * time.Second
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

type repairSchedule struct {
	first, due, last time.Time
	spacing, retry   time.Duration
}

func (r *repairSchedule) notice(now time.Time) {
	if r.first.IsZero() {
		r.first = now
	}
	r.due = now.Add(mergeInterval)
	if limit := r.first.Add(maxMerge); r.due.After(limit) {
		r.due = limit
	}
	if earliest := r.last.Add(r.spacing); r.due.Before(earliest) {
		r.due = earliest
	}
}

func (r *repairSchedule) result(now time.Time, restored bool, err error) {
	if errors.Is(err, errMissing) && r.first.IsZero() {
		r.notice(now)
		return
	}
	if err != nil {
		const minRetry = 100 * time.Millisecond
		r.retry = min(maxMerge, max(minRetry, backoffFactor*r.retry))
		r.due = now.Add(r.retry)
		return
	}
	r.due, r.first, r.retry = time.Time{}, time.Time{}, 0
	if restored {
		if now.Sub(r.last) >= repairWindow {
			r.spacing = 0
		}
		r.last = now
		r.spacing = min(maxMerge, max(mergeInterval, r.spacing*backoffFactor))
	}
}

func (s *Dialer) watch(ctx context.Context, notices <-chan struct{}) error {
	tick := time.NewTicker(min(s.cfg.CheckInterval, refreshInterval))
	defer tick.Stop()
	timer := time.NewTimer(mergeInterval)
	defer timer.Stop()
	var schedule repairSchedule
	for {
		var edge <-chan time.Time
		if !schedule.due.IsZero() {
			timer.Reset(time.Until(schedule.due))
			edge = timer.C
		}
		select {
		case <-ctx.Done():
			return nil
		case <-notices:
			if edge != nil && time.Now().Before(schedule.due) {
				if schedule.retry == 0 {
					schedule.notice(time.Now())
				}
				continue
			}
		case <-tick.C:
			if edge != nil && time.Now().Before(schedule.due) {
				continue
			}
		case <-edge:
		}
		restored, err := s.observe(ctx, edge != nil)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !temporary(err) {
			s.withdraw(ctx, err)
			slog.Error("sourcereturn stopped", "error", s.Err())
			return nil
		}

		schedule.result(time.Now(), restored, err)
		if restored {
			slog.Warn("sourcereturn restored missing owned objects")
		}
	}
}

func (s *Dialer) observe(ctx context.Context, repair bool) (bool, error) {
	s.inspection.Lock()
	defer s.inspection.Unlock()
	var restored bool
	var err error
	if h, ok := s.host.(*linuxSourceHost); ok {
		restored, err = h.inspectLive(ctx, repair, time.Now())
	} else {
		restored, err = s.host.check(ctx)
	}
	s.mu.Lock()
	s.paused = err
	s.mu.Unlock()
	return restored, err
}

// A process ID is unavailable from the readback. Name the affected
// reservation and any displaced jump rather than guessing its writer.
func (h *linuxSourceHost) allowRepair(now time.Time, object string) error {
	if now.Sub(h.repairs[0]) < repairWindow {
		return conflict(ErrReloadLimit, fmt.Sprintf("%s changed more than %d times in %v", object, repairLimit, repairWindow))
	}
	return nil
}
func (h *linuxSourceHost) recordRepair(now time.Time) {
	h.epoch++
	copy(h.repairs[:], h.repairs[1:])
	h.repairs[repairLimit-1] = now
}

func (h *linuxSourceHost) repair(ctx context.Context, current sourceInspection, write bool, now time.Time) (bool, error) {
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
	if !missing {
		if j.Guard.Token != "" && current.guard != j.Guard.Snapshot {
			return false, guardConflict()
		}
		return h.installObserved(ctx, current)
	}
	if !write {
		return false, errMissing
	}
	if err := h.allowRepair(now, name); err != nil {
		return false, err
	}
	if flushed {
		if err := h.driver.remove(ctx, returnNFT, current.objects[returnNFT]); err != nil {
			return false, mutationError(err)
		}
		current.objects[returnNFT] = ""
	}
	fixed, err := h.ensureGuard(ctx)
	if err != nil {
		return false, mutationError(err)
	}
	repaired, err := h.installObserved(ctx, current)
	if err == nil && (fixed || repaired) {
		h.recordRepair(now)
	}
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
