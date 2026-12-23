//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/djylb/sourcereturn/netown"
)

const (
	repairWindow  = netown.DefaultWindow
	repairLimit   = netown.DefaultLimit
	mergeInterval = netown.DefaultMerge
	maxMerge      = netown.DefaultMaxMerge
)

// Subscribe before Open returns. Recheck after any gap in coverage.
func (s *Dialer) notifications() chan struct{} {
	ch := make(chan struct{}, 1)
	kinds := map[string]netown.EventKind{"routing events": netown.RoutingEvents, "firewall events": netown.FirewallEvents}
	if s.cfg.Firewall != "" {
		delete(kinds, "firewall events")
	}
	for name, kind := range kinds {
		open := func() (netown.EventSocket, error) { return netown.OpenEvents(kind) }
		c, err := open()
		if err != nil {
			// The periodic readback goes on without notifications.
			slog.Warn("sourcereturn change notifications unavailable", "error", err)
		}
		err = s.scope.Go(name, func(ctx context.Context) error {
			return netown.ListenEvents(ctx, c, ch, mergeInterval, open)
		})
		if err != nil && c != nil {
			_ = c.Close()
		}
	}
	return ch
}

func repairBudget() netown.Budget {
	return netown.Budget{Limit: repairLimit, Window: repairWindow}
}

func newSchedule() netown.Schedule {
	return netown.Schedule{Merge: mergeInterval, MaxMerge: maxMerge, Window: repairWindow}
}

func (s *Dialer) watch(ctx context.Context, notices <-chan struct{}) error {
	tick := time.NewTicker(min(s.cfg.CheckInterval, refreshInterval))
	defer tick.Stop()
	timer := time.NewTimer(mergeInterval)
	defer timer.Stop()
	schedule := newSchedule()
	var checked time.Time
	for {
		var edge <-chan time.Time
		if !schedule.Due().IsZero() {
			timer.Reset(time.Until(schedule.Due()))
			edge = timer.C
		}
		select {
		case <-ctx.Done():
			return nil
		case <-notices:
			now := time.Now()
			// Changing routes of others can cause notices without end.
			busy := edge == nil && now.Sub(checked) < mergeInterval
			if busy || edge != nil && now.Before(schedule.Due()) {
				if !schedule.Retrying() {
					schedule.Notice(now)
				}
				continue
			}
		case <-tick.C:
			if edge != nil && time.Now().Before(schedule.Due()) {
				continue
			}
		case <-edge:
		}
		restored, err := s.observe(ctx, edge != nil)
		checked = time.Now()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !netown.Temporary(err) {
			s.withdraw(ctx, err)
			slog.Error("sourcereturn stopped", "error", s.Err())
			return nil
		}

		schedule.Result(time.Now(), restored, err)
		if restored {
			slog.Warn("sourcereturn restored missing owned objects")
		}
	}
}

func (s *Dialer) observe(ctx context.Context, repair bool) (bool, error) {
	s.inspection.Lock()
	defer s.inspection.Unlock()
	s.mu.Lock()
	active, generation := s.cfg.targets(), s.generation
	s.mu.Unlock()
	restored, err := s.host.inspectLive(ctx, repair, time.Now(), active)
	s.mu.Lock()
	if generation != s.generation && errors.Is(err, ErrNotLocal) {
		// The failed address check may describe a revoked endpoint.
		err = errors.Join(ErrTemporary, err)
	}
	s.mu.Unlock()
	s.setPause(&s.paused, err)
	return restored, err
}

// A successful inspection cannot clear a failed renewal, or vice versa.
func (s *Dialer) setPause(slot *error, err error) {
	s.mu.Lock()
	*slot = err
	paused := s.pauseLocked()
	now := time.Now()
	switch {
	case paused == nil:
		s.pauseSince = time.Time{}
	case s.pauseSince.IsZero():
		s.pauseSince = now
	case now.Sub(s.pauseSince) >= refreshInterval:
		s.pauseSince = now
		s.mu.Unlock()
		slog.Warn("admission still paused", "error", paused)
		return
	}
	s.mu.Unlock()
}

func (s *Dialer) renewLeases(ctx context.Context, notices chan<- struct{}, renew func(context.Context, time.Time) error) error {
	timer := time.NewTimer(refreshInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-timer.C:
			err := renew(ctx, now)
			if ctx.Err() != nil {
				return nil
			}
			s.setPause(&s.renewalErr, err)
			if err != nil {
				netown.RequestCheck(notices)
				timer.Reset(maxMerge)
			} else {
				timer.Reset(refreshInterval)
			}
		}
	}
}

func (h *linuxSourceHost) recordRepair(now time.Time) {
	h.epoch++
	h.repairs.Spend(now)
}

func (h *linuxSourceHost) verify(now sourceInspection) error {
	l := h.ledger()
	return l.Verify(now.observation())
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
	flushed := netown.FlushedTable(j.Owned[returnNFT], current.objects[returnNFT])
	missing := current.partial || flushed
	for i := range current.objects {
		if j.wants(i) && current.objects[i] == "" {
			missing = true
			if i != returnNFT {
				name = objectName(i)
			}
		}
	}
	if j.Guard.Token != "" && (current.guard == "" || netown.FlushedTable(j.Guard.Snapshot, current.guard)) {
		name = guardName
		missing = true
	}
	if !missing {
		if j.Guard.Token != "" && current.guard != j.Guard.Snapshot {
			return false, guardConflict()
		}
		return false, h.verify(current)
	}
	if !write {
		return false, netown.ErrMissing
	}
	if err := h.repairs.Allow(now, name); err != nil {
		return false, err
	}
	wrote := false
	defer func() {
		if wrote {
			h.recordRepair(now)
		}
	}()
	if flushed {
		if err := h.driver.remove(ctx, returnNFT, current.objects[returnNFT]); err != nil {
			return false, netown.MutationError(err)
		}
		wrote = true
		current.objects[returnNFT] = ""
	}
	fixed, err := h.ensureGuard(ctx)
	wrote = wrote || fixed
	if err != nil {
		return false, netown.MutationError(err)
	}
	repaired, err := h.installObserved(ctx, current)
	wrote = wrote || repaired
	return wrote && err == nil, err
}
