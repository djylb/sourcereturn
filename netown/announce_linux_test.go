//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestClaimName(t *testing.T) {
	for _, name := range []string{"", "@", "netown", "/tmp/netown", "@a b", "@" + fmt.Sprintf("%0107d", 1)} {
		if l, err := Claim(t.Context(), name); l != nil || !errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v", name, err)
		}
		if _, err := Claimed(name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestAnnouncementText(t *testing.T) {
	owner, n, ok := parseAnnouncement("one/0x20000000/29100+4098/32000+16")
	if !ok || owner != "one" || n != (Numbers{Mark: 1 << 29, Tables: Range{29100, 4098}, Priorities: Range{32000, 16}}) {
		t.Fatal(owner, n, ok)
	}
	for _, text := range []string{"", "one", "one/1/2+1", "one/x/2+1/3+1", "one/1/0+1/3+1", "one/1/2+4294967295/3+1", "one/1/4294967295+2/3+1", "one/1/2/3+1"} {
		if _, n, ok = parseAnnouncement(text); ok {
			t.Error(text, n)
		}
	}
	for _, bad := range []Numbers{{Tables: Range{0, 1}}, {Priorities: Range{math.MaxUint32, 2}}, {Tables: Range{1, maxRange + 1}}} {
		if _, err := Announce(t.Context(), "bad", bad); !errors.Is(err, ErrInvalid) {
			t.Error(bad, err)
		}
	}
	for _, name := range []string{"", "a/b", "a b"} {
		if _, err := Announce(t.Context(), name, Numbers{Mark: 1}); !errors.Is(err, ErrInvalid) {
			t.Error(name, err)
		}
	}
}

// chooseTogether follows the documented procedure.
func chooseTogether(ctx context.Context, owner string) (Numbers, func(), error) {
	n := Numbers{Tables: Range{Count: 3}}
	unlock, err := LockAllocation(ctx)
	if err != nil {
		return n, nil, err
	}
	defer unlock()
	u := NewInventory(Reservations{})
	if err = u.UseAnnounced(""); err != nil {
		return n, nil, err
	}
	if n.Mark, err = u.SelectMark(0, 0); err != nil {
		return n, nil, err
	}
	if n.Tables.First, err = u.SelectTables(n.Tables.Count, 0); err != nil {
		return n, nil, err
	}
	release, err := Announce(ctx, owner, n)
	return n, release, err
}

// Owners that choose at the same moment never share a number, although
// nothing with the numbers is installed.
func TestSimultaneousChoice(t *testing.T) {
	prefix := fmt.Sprintf("test-%d-", os.Getpid())
	chosen := make([]Numbers, 8)
	var wg sync.WaitGroup
	for i := range chosen {
		wg.Go(func() {
			n, release, err := chooseTogether(t.Context(), prefix+strconv.Itoa(i))
			if err != nil {
				t.Error(err)
				return
			}
			t.Cleanup(release)
			chosen[i] = n
		})
	}
	wg.Wait()
	var mask uint32
	used := make(map[uint32]bool)
	for _, n := range chosen {
		if n.Mark == 0 || mask&n.Mark != 0 {
			t.Fatal("mark chosen twice", chosen)
		}
		mask |= n.Mark
		for i := range n.Tables.Count {
			if used[n.Tables.First+i] {
				t.Fatal("table chosen twice", chosen)
			}
			used[n.Tables.First+i] = true
		}
	}
	u := NewInventory(Reservations{})
	if err := u.UseAnnounced(prefix); err != nil {
		t.Fatal(err)
	}
	if usedMarks(u)&mask != 0 {
		t.Fatal("own announcements count")
	}
}

func TestLockAllocationGivesUp(t *testing.T) {
	unlock, err := LockAllocation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if _, err := LockAllocation(t.Context()); !Temporary(err) || time.Since(start) != lockWait {
			t.Fatal(err, time.Since(start))
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := LockAllocation(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

// Sentinels of a package on top match the errors of this one.
func TestWrappedSentinel(t *testing.T) {
	outer := fmt.Errorf("outer: %w", ErrConflict)
	err := Conflict(ErrTableInUse, "x")
	if !errors.Is(err, outer) || !errors.Is(outer, ErrConflict) || errors.Is(err, fmt.Errorf("outer: %w", ErrInvalid)) || errors.Is(err, nil) {
		t.Fatal(err)
	}
}
