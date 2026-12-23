//go:build linux && !android

package netown

import (
	"errors"
	"fmt"
	"time"
)

// Schedule decides when to inspect the host again. It merges a burst of
// notices, spaces consecutive restorations and backs off after errors.
type Schedule struct {
	first, due, last time.Time
	spacing, retry   time.Duration
	// Merge is the quiet time after a notice, MaxMerge the longest delay
	// of the first one. Window forgets earlier restorations.
	Merge, MaxMerge, Window time.Duration
}

// Due returns the time of the next inspection, zero for none.
func (s *Schedule) Due() time.Time { return s.due }

// Retrying reports whether the next inspection follows an error.
func (s *Schedule) Retrying() bool { return s.retry != 0 }

// Notice records a change on the host.
func (s *Schedule) Notice(now time.Time) {
	if s.first.IsZero() {
		s.first = now
	}
	s.due = now.Add(s.Merge)
	if limit := s.first.Add(s.MaxMerge); s.due.After(limit) {
		s.due = limit
	}
	if earliest := s.last.Add(s.spacing); s.due.Before(earliest) {
		s.due = earliest
	}
}

// Result records the outcome of an inspection.
func (s *Schedule) Result(now time.Time, restored bool, err error) {
	if errors.Is(err, ErrMissing) && s.first.IsZero() {
		s.Notice(now)
		return
	}
	if err != nil {
		const minRetry = 100 * time.Millisecond
		s.retry = min(s.MaxMerge, max(minRetry, backoffFactor*s.retry))
		s.due = now.Add(s.retry)
		return
	}
	s.due, s.first, s.retry = time.Time{}, time.Time{}, 0
	if restored {
		if now.Sub(s.last) >= s.Window {
			s.spacing = 0
		}
		s.last = now
		s.spacing = min(s.MaxMerge, max(s.Merge, s.spacing*backoffFactor))
	}
}

// Budget limits restorations, so that two programs which keep undoing
// each other's changes come to rest. A zero Limit allows any number.
type Budget struct {
	used   []time.Time
	Limit  int
	Window time.Duration
}

// Allow reports ErrReloadLimit when the budget is spent. A process ID is
// unavailable from a readback, so the error names the affected object.
func (b *Budget) Allow(now time.Time, object string) error {
	if b.Limit > 0 && len(b.used) >= b.Limit && now.Sub(b.used[0]) < b.Window {
		return Conflict(ErrReloadLimit, fmt.Sprintf("%s changed more than %d times in %v", object, b.Limit, b.Window))
	}
	return nil
}

// Spend records one restoration.
func (b *Budget) Spend(now time.Time) {
	b.used = append(b.used, now)
	b.used = b.used[max(0, len(b.used)-b.Limit):]
}

// Reset forgives all earlier restorations.
func (b *Budget) Reset() { b.used = nil }
