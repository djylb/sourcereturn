//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// firstTable starts the search for a routing table nobody uses.
const firstTable = 29100

// Inventory lists the identifiers in use on a host, each with a
// description of its user, and selects free ones.
type Inventory struct {
	Tables, Priorities map[uint32]string
	// Exact returns the bits to reserve for a comparison or a write of a
	// whole mark with the given value. Nil reserves every bit.
	Exact func(value uint32) uint32
	// Marks is indexed by bit.
	Marks [32]string
	// Before is the priority of the first rule that an own rule must precede.
	Before uint32
}

// Scan selects what [ReadInventory] leaves out and how it reads marks.
type Scan struct {
	// OwnRoute and OwnRule report the caller's objects, which do not
	// count. Nil counts all.
	OwnRoute func(v6 bool, table uint32, row RoutingRecord) bool
	OwnRule  func(v6 bool, priority, table uint32, row RoutingRecord) bool
	// Exact is [Inventory.Exact].
	Exact func(value uint32) uint32
	// Own is the start of the owner in the caller's own announcements.
	Own      string
	Reserved Reservations
}

// ReadInventory reads everything that is in use in the network namespace:
// routes and policy rules in both families, names of routing tables, the
// rules of nftables and of the legacy tables, and what other programs
// announced. Hold [LockAllocation] while choosing from it. An unreadable
// part is an error, never an omission.
func ReadInventory(ctx context.Context, s Scan) (*Inventory, error) {
	u := NewInventory(s.Reserved)
	u.Exact = s.Exact
	for _, v6 := range []bool{false, true} {
		if err := u.readRouting(ctx, v6, s); err != nil {
			return nil, err
		}
	}
	if err := u.UseTableNames(); err != nil {
		return nil, err
	}
	if err := u.UseAnnounced(s.Own); err != nil {
		return nil, err
	}
	if err := VisitAllRules(ctx, u.UseFirewall); err != nil {
		return nil, err
	}
	return u, nil
}

func (u *Inventory) readRouting(ctx context.Context, v6 bool, s Scan) error {
	rules, err := Records(ctx, v6, Rules)
	if err != nil {
		return err
	}
	var table, priority uint32
	for _, row := range rules {
		if table, err = row.Table(); err != nil {
			return err
		}
		if priority, err = row.Number(PriorityField); err != nil {
			return err
		}
		if s.OwnRule != nil && s.OwnRule(v6, priority, table, row) {
			continue
		}
		if _, err = u.UseRule(FamilyArg(v6), priority, table, row); err != nil {
			return err
		}
	}
	routes, err := Records(ctx, v6, Routes)
	if err != nil {
		return err
	}
	for _, row := range routes {
		if table, err = row.Table(); err != nil {
			return err
		}
		if s.OwnRoute == nil || !s.OwnRoute(v6, table, row) {
			u.UseRoute(FamilyArg(v6), table)
		}
	}
	return nil
}

// NewInventory returns an inventory that holds only the reservations. Use
// [ReadInventory] for the state of the host.
func NewInventory(res Reservations) *Inventory {
	u := &Inventory{Tables: make(map[uint32]string), Priorities: make(map[uint32]string), Before: MainPriority}
	const caller = "caller reservation"
	for _, id := range res.Tables {
		u.Tables[id] = caller
	}
	for _, id := range res.Priorities {
		u.Priorities[id] = caller
	}
	u.UseMask(res.MarkMask, caller)
	return u
}

// UseMask reserves mark bits. The first user of a bit is kept.
func (u *Inventory) UseMask(mask uint32, who string) {
	for mask != 0 {
		i := bits.TrailingZeros32(mask)
		if u.Marks[i] == "" {
			u.Marks[i] = who
		}
		mask &= (mask - 1)
	}
}

// UseFirewall reserves the mark bits that a packet filter rule reads or
// writes. Its comments do not count.
func (u *Inventory) UseFirewall(line RuleLine) {
	text := WithoutComments(line.Text, line.Saved)
	mask := NFTMarkMask(text)
	if line.Saved {
		mask = LegacyMarkMask(text)
	}
	if mask == math.MaxUint32 && u.Exact != nil {
		mask = markConstants(text, u.Exact)
	}
	u.UseMask(mask, line.String())
}

// UseRoute reserves the table of a route.
func (u *Inventory) UseRoute(fam string, table uint32) {
	if table != 0 {
		u.Tables[table] = fmt.Sprintf("%s route in table %d", fam, table)
	}
}

// UseRule reserves the priority, table and mark bits of a policy rule and
// returns the description it recorded.
func (u *Inventory) UseRule(fam string, priority, table uint32, row RoutingRecord) (string, error) {
	who := fmt.Sprintf("%s policy rule priority %d table %d", fam, priority, table)
	u.Priorities[priority] = who
	if table != 0 {
		u.Tables[table] = who
	}
	if row["fwmark"] == nil && row["fwmask"] == nil {
		return who, nil
	}
	value, mask, err := row.Mark()
	if mask == 0 && err != nil {
		return who, Conflict(ErrMarkInUse, who+" unreadable mask")
	}
	used := mask
	if u.Exact != nil && mask == math.MaxUint32 && err == nil {
		used = u.Exact(value)
	}
	u.UseMask(used, fmt.Sprintf("%s mask %#x", who, mask))
	return who, nil
}

// markConstants collects the constants of a rule that compares or writes
// a whole mark. Copies between marks introduce no new value.
func markConstants(line string, reserve func(uint32) uint32) uint32 {
	var used uint32
	fields := strings.Fields(strings.ToLower(line))
	for i, word := range fields {
		switch word {
		case markField, "--set-mark", "--set-xmark", markOption, "--tproxy-mark", orMarkOption, xorMarkOption:
			j := i + 1
			if j < len(fields) {
				switch fields[j] {
				case setWord, "==", "!=", "|", "&", "^":
					j++
				}
			}
			if j < len(fields) {
				token, _, _ := strings.Cut(fields[j], "/")
				if v, err := strconv.ParseUint(token, 0, 32); err == nil {
					used |= reserve(uint32(v))
				}
			}
		}
	}
	return used
}

// MarkError reports the first conflict among the requested mark bits.
func (u *Inventory) MarkError(mask uint32) error {
	for mask != 0 {
		bit := mask & -mask
		mask &^= bit
		if who := u.Marks[bits.TrailingZeros32(bit)]; who != "" {
			return Conflict(ErrMarkInUse, fmt.Sprintf("mark %#x: %s", bit, who))
		}
	}
	return nil
}

// SelectMark checks every bit of an explicit mask, otherwise reuses the
// last mask if free or selects one free bit.
func (u *Inventory) SelectMark(explicit, last uint32) (uint32, error) {
	if explicit != 0 {
		return explicit, u.MarkError(explicit)
	}
	if last != 0 && u.MarkError(last) == nil {
		return last, nil
	}
	// Bits that programs with fixed marks rarely choose come first.
	for _, i := range [...]int{29, 26, 31} {
		if u.Marks[i] == "" {
			return 1 << i, nil
		}
	}
	var owners []string
	for i, who := range u.Marks {
		if who == "" {
			return 1 << i, nil
		}
		if i == 0 || who != u.Marks[i-1] {
			owners = append(owners, who)
		}
	}
	return 0, Conflict(ErrMarkInUse, "all mark bits: "+strings.Join(owners, ", "))
}

// firstUsed returns the first identifier of a block that is not available.
func firstUsed(used map[uint32]string, start, count uint32) (uint32, bool) {
	for id := start; id-start < count; id++ {
		if used[id] != "" {
			return id, true
		}
	}
	return 0, false
}

// SelectTable returns a free routing table. An explicit one is only
// checked. The last choice is preferred while it is free.
func (u *Inventory) SelectTable(explicit, last uint32) (uint32, error) {
	if explicit != 0 {
		if who := u.Tables[explicit]; who != "" || ReservedTable(explicit) {
			return 0, Conflict(ErrTableInUse, fmt.Sprintf("%d: %s", explicit, who))
		}
		return explicit, nil
	}
	return u.SelectTables(1, last)
}

// SelectTables returns the first of count consecutive free tables, or zero
// for an empty request.
func (u *Inventory) SelectTables(count, last uint32) (uint32, error) {
	if count == 0 {
		return 0, nil
	}
	end := uint64(last) + uint64(count) - 1
	if last != 0 && end <= math.MaxUint32 && (end < firstReservedTable || last > lastReservedTable) {
		if _, taken := firstUsed(u.Tables, last, count); !taken {
			return last, nil
		}
	}
	for start := uint32(firstTable); start != 0 && start <= math.MaxUint32-count+1; {
		id, taken := firstUsed(u.Tables, start, count)
		if !taken {
			return start, nil
		}
		start = id + 1
	}
	return 0, Conflict(ErrTableInUse, "all private tables occupied")
}

// SelectPriority returns the lowest free priority before every rule that
// could intercept the own one.
func (u *Inventory) SelectPriority(explicit, last uint32) (uint32, error) {
	free := func(id uint32) bool { return id != 0 && id < u.Before && u.Priorities[id] == "" }
	if explicit != 0 {
		if free(explicit) {
			return explicit, nil
		}
		who := u.Priorities[explicit]
		if who == "" {
			who = fmt.Sprintf("may be intercepted by rule %d", u.Before)
		}
		return 0, Conflict(ErrPriorityInUse, fmt.Sprintf("%d: %s", explicit, who))
	}
	if free(last) {
		return last, nil
	}
	for id := uint32(1); id < u.Before; id++ {
		if free(id) {
			return id, nil
		}
	}
	return 0, u.noPriority(u.Before)
}

// SelectPriorities returns the first of count consecutive free priorities
// that come after as many existing rules as possible, yet before the
// rule with the priority limit. An empty request returns zero.
func (u *Inventory) SelectPriorities(count, limit, last uint32) (uint32, error) {
	if count == 0 {
		return 0, nil
	}
	if last != 0 && last < limit && limit-last >= count {
		if _, taken := firstUsed(u.Priorities, last, count); !taken {
			return last, nil
		}
	}
	free := uint32(0)
	for id := limit - 1; id != 0 && limit != 0; id-- {
		if u.Priorities[id] != "" {
			free = 0
			continue
		}
		if free++; free == count {
			return id, nil
		}
	}
	return 0, u.noPriority(limit)
}

func (u *Inventory) noPriority(limit uint32) error {
	return Conflict(ErrPriorityInUse, fmt.Sprintf("no free priority before rule %d (%s)", limit, u.Priorities[limit]))
}

// UseTableNames reserves the tables that the configuration of the host names.
func (u *Inventory) UseTableNames() error {
	paths := []string{"/etc/iproute2/rt_tables", "/usr/lib/iproute2/rt_tables"}
	for _, d := range []string{"/etc/iproute2/rt_tables.d", "/usr/lib/iproute2/rt_tables.d"} {
		entries, err := os.ReadDir(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".conf") {
				paths = append(paths, filepath.Join(d, entry.Name()))
			}
		}
	}
	for _, p := range paths {
		b, e := fs.ReadFile(os.DirFS("/"), strings.TrimPrefix(p, "/"))
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		for line := range strings.Lines(string(b)) {
			content, _, _ := strings.Cut(line, "#")
			fields := strings.Fields(content)
			if len(fields) == 0 {
				continue
			}
			n, e := strconv.ParseUint(fields[0], 0, 32)
			if e != nil {
				return fmt.Errorf("cannot verify reserved routing table number in %s: %w", p, e)
			}
			u.Tables[uint32(n)] = p
		}
	}
	return nil
}
