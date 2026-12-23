//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	allocationLock = "@netown/allocation"
	numbersPrefix  = "@netown/numbers/"
	// lockWait is more than the readings of a slow host take.
	lockWait = 30 * time.Second
	// maxRange bounds what one announcement can occupy.
	maxRange = 1 << 16
)

// Range is a block of consecutive identifiers.
type Range struct{ First, Count uint32 }

func (r Range) valid() bool {
	return r.Count == 0 || r.First != 0 && r.Count <= maxRange && r.First <= math.MaxUint32-r.Count+1
}

func (r Range) use(used map[uint32]string, who string) {
	for i := range r.Count {
		used[r.First+i] = who
	}
}

func (r Range) String() string { return fmt.Sprintf("%d+%d", r.First, r.Count) }

func parseRange(s string) (Range, bool) {
	first, count, ok := strings.Cut(s, "+")
	a, err := strconv.ParseUint(first, 10, 32)
	b, countErr := strconv.ParseUint(count, 10, 32)
	r := Range{uint32(a), uint32(b)}
	return r, ok && err == nil && countErr == nil && r.valid()
}

// Numbers are the identifiers that one owner has chosen.
type Numbers struct {
	Mark               uint32
	Tables, Priorities Range
}

// LockAllocation orders all programs of the network namespace that choose
// numbers with this package. Hold it from [ReadInventory] until [Announce]
// returned, or, without an announcement, until every object with the new
// numbers is installed and verified. It waits for another holder for a
// limited time and then fails with ErrTemporary. The function it returns
// ends the lock.
func LockAllocation(ctx context.Context) (func(), error) {
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	const retry = 10 * time.Millisecond
	for {
		l, err := Claim(ctx, allocationLock)
		if err == nil {
			return func() { _ = l.Close() }, nil
		}
		if !errors.Is(err, ErrOwnerConflict) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, &CheckError{Reason: ErrTemporary, Object: "allocation lock", Err: context.Cause(ctx)}
		case <-time.After(retry):
		}
	}
}

// Announce keeps the numbers of owner from every other program that uses
// this package, whether objects with them are installed or not. The
// announcement is a socket name, visible in the whole network namespace.
// It ends with the function that Announce returns or with the process. Owner consists of letters,
// digits, dots, dashes and underscores.
func Announce(ctx context.Context, owner string, n Numbers) (func(), error) {
	if owner == "" || ruleName(owner) != owner || !n.Tables.valid() || !n.Priorities.valid() {
		return nil, fmt.Errorf("%w: announcement of %q", ErrInvalid, owner)
	}
	l, err := Claim(ctx, fmt.Sprintf("%s%s/%#x/%v/%v", numbersPrefix, owner, n.Mark, n.Tables, n.Priorities))
	if err != nil {
		return nil, err
	}
	return func() { _ = l.Close() }, nil
}

// UseAnnounced reserves what other programs have announced. Announcements
// whose owner starts with own are skipped, unless own is empty.
func (u *Inventory) UseAnnounced(own string) error {
	names, err := claims()
	if err != nil {
		return err
	}
	for _, name := range names {
		text, ok := strings.CutPrefix(name, numbersPrefix)
		if !ok || own != "" && strings.HasPrefix(text, own) {
			continue
		}
		owner, n, ok := parseAnnouncement(text)
		if !ok {
			continue // Not made by this package.
		}
		who := "announced by " + ruleName(owner)
		u.UseMask(n.Mark, who)
		n.Tables.use(u.Tables, who)
		n.Priorities.use(u.Priorities, who)
	}
	return nil
}

func parseAnnouncement(text string) (string, Numbers, bool) {
	const parts = 4
	fields := strings.Split(text, "/")
	if len(fields) != parts {
		return "", Numbers{}, false
	}
	mark, err := strconv.ParseUint(fields[1], 0, 32)
	tables, tablesOK := parseRange(fields[2])
	priorities, prioritiesOK := parseRange(fields[3])
	return fields[0], Numbers{uint32(mark), tables, priorities}, err == nil && tablesOK && prioritiesOK
}
