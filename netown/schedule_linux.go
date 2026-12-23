//go:build linux && !android

package netown

import (
	"errors"
	"fmt"
	"time"
)

// Defaults of [Schedule] and [Budget].
const (
	DefaultMerge    = time.Second
	DefaultMaxMerge = 5 * time.Second
	DefaultWindow   = time.Minute
	DefaultLimit    = 5
)

// unlimited stays in range when it is doubled or added to a time.
const unlimited = time.Duration(1 << 61)

// orDefault resolves zero to the default and a negative value to none.
func orDefault(d, zero, none time.Duration) time.Duration {
	switch {
	case d == 0:
		return zero
	case d < 0:
		return none
	}
	return d
}

// Schedule decides when to inspect the host again. It merges a burst of
// notices, spaces consecutive restorations and backs off after errors.
// The zero value has the defaults.
type Schedule struct {
	first, due, last time.Time
	spacing, retry   time.Duration
	// Merge is the quiet time after a notice, negative for none.
	// MaxMerge is the longest delay of the first notice, of the next
	// restoration and after an error, negative for no limit. Window
	// forgets earlier restorations, a negative one never does.
	Merge, MaxMerge, Window time.Duration
}

// Due returns the time of the next inspection, zero for none.
func (s *Schedule) Due() time.Time { return s.due }

// Retrying reports whether the next inspection follows an error.
func (s *Schedule) Retrying() bool { return s.retry != 0 }

func (s *Schedule) merge() time.Duration { return orDefault(s.Merge, DefaultMerge, 0) }

func (s *Schedule) maxMerge() time.Duration {
	return orDefault(s.MaxMerge, DefaultMaxMerge, unlimited)
}

// Notice records a change on the host.
func (s *Schedule) Notice(now time.Time) {
	if s.first.IsZero() {
		s.first = now
	}
	s.due = now.Add(s.merge())
	if limit := s.first.Add(s.maxMerge()); s.due.After(limit) {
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
		s.retry = min(s.maxMerge(), max(minRetry, backoffFactor*s.retry))
		s.due = now.Add(s.retry)
		return
	}
	s.due, s.first, s.retry = time.Time{}, time.Time{}, 0
	if restored {
		if now.Sub(s.last) >= orDefault(s.Window, DefaultWindow, unlimited) {
			s.spacing = 0
		}
		s.last = now
		s.spacing = min(s.maxMerge(), max(s.merge(), s.spacing*backoffFactor))
	}
}

// Budget limits restorations, so that two programs which keep undoing
// each other's changes come to rest. The zero value has the defaults.
type Budget struct {
	used []time.Time
	// Limit is the number of restorations within Window, negative for any
	// number. A negative Window never forgets one.
	Limit  int
	Window time.Duration
}

func (b *Budget) limit() int {
	if b.Limit == 0 {
		return DefaultLimit
	}
	return b.Limit
}

// Allow reports ErrReloadLimit when the budget is spent. A process ID is
// unavailable from a readback, so the error names the affected object.
func (b *Budget) Allow(now time.Time, object string) error {
	limit, window := b.limit(), orDefault(b.Window, DefaultWindow, unlimited)
	if limit > 0 && len(b.used) >= limit && now.Sub(b.used[len(b.used)-limit]) < window {
		return Conflict(ErrReloadLimit, fmt.Sprintf("%s changed more than %d times in %v", object, limit, window))
	}
	return nil
}

// Spend records one restoration.
func (b *Budget) Spend(now time.Time) {
	limit := b.limit()
	if limit < 0 {
		b.used = nil
		return
	}
	b.used = append(b.used, now)
	b.used = b.used[max(0, len(b.used)-limit):]
}

// Reset forgives all earlier restorations.
func (b *Budget) Reset() { b.used = nil }
