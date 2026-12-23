//go:build linux && !android

package netown

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testSchedule() Schedule {
	return Schedule{Merge: time.Second, MaxMerge: 5 * time.Second, Window: time.Minute}
}

func TestScheduleMergesAndSpaces(t *testing.T) {
	s := testSchedule()
	b := Budget{Limit: 5, Window: s.Window}
	start := time.Unix(1000, 0)
	for n := range 12 {
		s.Notice(start.Add(time.Duration(n) * 400 * time.Millisecond))
	}
	if !s.Due().Equal(start.Add(s.MaxMerge)) {
		t.Fatal(s)
	}
	for i := range b.Limit {
		now := start.Add(time.Duration(i) * s.MaxMerge)
		if err := b.Allow(now, "test"); err != nil {
			t.Fatal(err)
		}
		b.Spend(now)
		s.Result(now, true, nil)
		s.Notice(now)
		if delay := s.Due().Sub(now); delay < s.Merge || delay > s.MaxMerge {
			t.Fatal(delay)
		}
	}
	if !errors.Is(b.Allow(start.Add(30*time.Second), "test"), ErrReloadLimit) || b.Allow(start.Add(b.Window), "test") != nil {
		t.Fatal(b)
	}
	b.Reset()
	if err := b.Allow(start.Add(30*time.Second), "test"); err != nil {
		t.Fatal(err)
	}
}

func TestScheduleBacksOff(t *testing.T) {
	s := testSchedule()
	now := time.Unix(12345, 0)
	for range 12 {
		s.Result(now, false, unix.EINTR)
		if s.Due().Sub(now) > s.MaxMerge || !s.Due().After(now) || !s.Retrying() {
			t.Fatal(s)
		}
		now = s.Due()
	}
	s.Result(now, false, nil)
	if !s.Due().IsZero() || s.Retrying() {
		t.Fatal(s)
	}
}
