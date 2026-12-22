//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	repairWindow  = time.Minute
	repairLimit   = 5
	mergeInterval = time.Second
	maxMerge      = 5 * time.Second
	tableWord     = "table"
)

type eventSocket interface {
	Receive() ([]netlink.Message, error)
	Close() error
}

// Filter member churn before it fills the socket receive queue. BPF
// loads network byte order, while nlmsg_type is a native-endian field.
func eventFilter() []bpf.Instruction {
	const typeOffset, typeWidth = 4, 2
	code := []bpf.Instruction{bpf.LoadAbsolute{Off: typeOffset, Size: typeWidth}}
	for _, op := range []uint16{unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM, unix.NFT_MSG_NEWGEN} {
		id := binary.NativeEndian.AppendUint16(nil, unix.NFNL_SUBSYS_NFTABLES<<8|op)
		code = append(code, bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(binary.BigEndian.Uint16(id)), SkipFalse: 1}, bpf.RetConstant{Val: 0})
	}
	return append(code, bpf.RetConstant{Val: math.MaxUint32})
}

func openEvents() eventSocket {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)})
	if err != nil {
		return nil
	}
	if filter, e := bpf.Assemble(eventFilter()); e == nil {
		// Restricted hosts can still filter notifications in userspace.
		if e = c.SetBPF(filter); e != nil {
			slog.Debug("firewall event filter unavailable", "error", e)
		}
	}
	return c
}

func requestCheck(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func receiveEvents(ctx context.Context, c eventSocket, ch chan<- struct{}) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer func() {
		if stop() {
			_ = c.Close()
		}
	}()
	for ctx.Err() == nil {
		msgs, err := c.Receive()
		if err != nil {
			requestCheck(ch)
			if errors.Is(err, unix.ENOBUFS) {
				continue
			}
			return
		}
		for _, m := range msgs {
			switch uint16(m.Header.Type) & 0xff {
			case unix.NFT_MSG_DELTABLE, unix.NFT_MSG_DELCHAIN, unix.NFT_MSG_DELRULE, unix.NFT_MSG_DELSET:
				requestCheck(ch)
			}
		}
	}
}

// Subscribe before Open returns. Recheck after any gap in coverage.
func (s *Dialer) notifications() chan struct{} {
	ch := make(chan struct{}, 1)
	if s.cfg.Firewall != "" {
		return ch
	}
	c := openEvents()
	err := s.scope.Go("firewall events", func(ctx context.Context) error {
		return listenEvents(ctx, c, ch, openEvents)
	})
	if err != nil && c != nil {
		_ = c.Close()
	}
	return ch
}

func listenEvents(ctx context.Context, c eventSocket, ch chan<- struct{}, open func() eventSocket) error {
	for {
		if c != nil {
			receiveEvents(ctx, c, ch)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(mergeInterval):
			c = open()
			if c != nil {
				requestCheck(ch)
			}
		}
	}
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
				requestCheck(notices)
				timer.Reset(maxMerge)
			} else {
				timer.Reset(refreshInterval)
			}
		}
	}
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
	for i := range current.objects {
		if j.wants(i) && current.objects[i] == "" {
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
		return false, h.verifyObserved(current.objects)
	}
	if !write {
		return false, errMissing
	}
	if err := h.allowRepair(now, name); err != nil {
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
			return false, mutationError(err)
		}
		wrote = true
		current.objects[returnNFT] = ""
	}
	fixed, err := h.ensureGuard(ctx)
	wrote = wrote || fixed
	if err != nil {
		return false, mutationError(err)
	}
	repaired, err := h.installObserved(ctx, current)
	wrote = wrote || repaired
	return wrote && err == nil, err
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
