//go:build linux && !android

package sourcereturn

import (
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
)

// Collect all foreign users in one pass, including references to empty
// tables. An installed driver's private objects are compared separately,
// byte for byte, with its journal.
type inventory struct {
	tables, priorities map[uint32]string
	marks              [32]string
	blocked            map[endpoint]error
	before             uint32
	lanOnly            bool
	local, unicast     [2]bool
}

func newInventory(res Reservations) *inventory {
	u := &inventory{tables: make(map[uint32]string), priorities: make(map[uint32]string), blocked: make(map[endpoint]error), before: mainPriority}
	const caller = "caller reservation"
	for _, id := range res.Tables {
		u.tables[id] = caller
	}
	for _, id := range res.Priorities {
		u.priorities[id] = caller
	}
	u.useMask(res.MarkMask, caller)
	return u
}

func (u *inventory) useMask(mask uint32, who string) {
	for mask != 0 {
		i := bits.TrailingZeros32(mask)
		if u.marks[i] == "" {
			u.marks[i] = who
		}
		mask &= (mask - 1)
	}
}

// Read the numeric chain header emitted by nft -n.
func earlierNAT(line string) bool {
	header, _, _ := strings.Cut(strings.TrimSpace(line), ";")
	hook, ok := strings.CutPrefix(header, "type nat hook ")
	if !ok {
		return false
	}
	name, number, found := strings.Cut(hook, " priority ")
	if !found {
		return true
	}
	priority, err := strconv.Atoi(number)
	switch name {
	case "output", "prerouting":
		return err != nil || priority <= destinationPriority
	case "postrouting":
		return err != nil || priority <= sourcePriority
	default:
		return false
	}
}

func (u *inventory) firewall(c Config, line, who string, legacy bool) {
	line = withoutRuleComments(line, legacy)
	if !legacy && len(c.Forwarded) != 0 && earlierNAT(line) {
		// A chain may delegate through maps or jumps. An earlier address
		// translation cannot be undone by a later identity binding.
		for _, g := range c.groups() {
			if g.lan {
				for _, ap := range g.targets {
					u.blocked[endpoint{g.protocol, ap}] = conflict(ErrTargetConflict, who+" has earlier or equal NAT priority")
				}
			}
		}
	}
	if strings.Contains(strings.ToLower(line), "dnat") || strings.Contains(strings.ToLower(line), "redirect") {
		for _, group := range c.groups() {
			if group.lan {
				continue
			}
			for _, ap := range group.targets {
				key := endpoint{group.protocol, ap}
				if key.dnatConflict(line) {
					u.blocked[key] = conflict(ErrTargetConflict, fmt.Sprintf("%s DNAT conflicts with %s %s", who, key.protocol, ap))
				}
			}
		}
	}
	if c.lanOnly() {
		u.useMask(lanMarks(line, legacy), who)
		return
	}
	if legacy {
		u.useMask(legacyMarkMask(line), who)
	} else {
		u.useMask(nftMarkMask(line), who)
	}
}

// The LAN selector is an exact value, not a bit carried through foreign
// rules. Copies between packet and connection marks introduce no new
// values. Reserve constants and masked fields that could generate our tag.
func lanMarks(line string, legacy bool) uint32 {
	mask := nftMarkMask(line)
	if legacy {
		mask = legacyMarkMask(line)
	}
	if mask != math.MaxUint32 {
		return mask
	}
	var used uint32
	fields := strings.Fields(strings.ToLower(line))
	for i, word := range fields {
		switch word {
		case "mark", "--set-mark", "--set-xmark", "--mark", "--tproxy-mark", orMarkOption, xorMarkOption:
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
					used |= exactMarkBit(uint32(v))
				}
			}
		}
	}
	return used
}

func (u *inventory) markError(bit uint32) error {
	if bit != 0 {
		if who := u.marks[bits.TrailingZeros32(bit)]; who != "" {
			return conflict(ErrMarkInUse, fmt.Sprintf("mark %#x: %s", bit, who))
		}
	}
	return nil
}

func (u *inventory) selectMark(bit, last uint32) (uint32, error) {
	if bit != 0 {
		return bit, u.markError(bit)
	}
	if last != 0 && u.markError(last) == nil {
		return last, nil
	}
	var owners []string
	for i, who := range u.marks {
		if who == "" {
			return 1 << i, nil
		}
		if i == 0 || who != u.marks[i-1] {
			owners = append(owners, who)
		}
	}
	return 0, conflict(ErrMarkInUse, "all mark bits: "+strings.Join(owners, ", "))
}

func (u *inventory) selectID(reason ReasonError, explicit, last uint32) (uint32, error) {
	used := u.tables
	limit := uint32(math.MaxUint32)
	if reason == ErrPriorityInUse {
		used = u.priorities
		limit = u.before - 1
	}
	free := func(id uint32) bool {
		return id != 0 && id <= limit && used[id] == "" && (reason != ErrTableInUse || !reservedTable(id))
	}
	if explicit != 0 {
		if free(explicit) {
			return explicit, nil
		}
		who := used[explicit]
		if who == "" {
			who = fmt.Sprintf("may be intercepted by rule %d", u.before)
		}
		return 0, conflict(reason, fmt.Sprintf("%d: %s", explicit, who))
	}
	if free(last) {
		return last, nil
	}
	start := uint32(1)
	if reason == ErrTableInUse {
		const firstPrivateTable = 100000
		start = firstPrivateTable
	}
	for id := start; id != 0 && id <= limit; id++ {
		if free(id) {
			return id, nil
		}
	}
	if reason == ErrPriorityInUse {
		return 0, conflict(reason, fmt.Sprintf("no free priority before rule %d (%s)", u.before, u.priorities[u.before]))
	}
	return 0, conflict(reason, "all private tables occupied")
}

func (u *inventory) choose(c Config, last Resources) (Resources, error) {
	var r Resources
	var err error
	if r.Table, err = u.selectID(ErrTableInUse, c.Table, last.Table); err != nil {
		return r, err
	}
	if r.Priority, err = u.selectID(ErrPriorityInUse, c.Priority, last.Priority); err != nil {
		return r, err
	}
	if c.LANMark != 0 {
		if err = u.markError(c.LANMark); err != nil {
			return r, err
		}
	}
	if c.lanOnly() && c.MarkBit == 0 && (last.MarkBit == 0 || u.markError(last.MarkBit) != nil) {
		for i := len(u.marks) - 1; i >= 0; i-- {
			if u.marks[i] == "" {
				return Resources{Table: r.Table, Priority: r.Priority, MarkBit: 1 << i}, nil
			}
		}
	}
	r.MarkBit, err = u.selectMark(c.MarkBit, last.MarkBit)
	if err == nil && len(c.Forwarded) > 0 && (!c.lanOnly() || c.LANMark != 0) {
		// A reverse lookup on marked LAN input has iif lo. Its mark
		// must not match the local service rule, even with strict RPF.
		copyUsed := *u
		copyUsed.useMask(r.MarkBit, "local route")
		r.LANMark, err = copyUsed.selectMark(c.LANMark, last.LANMark)
	}
	return r, err
}

func (u *inventory) rule(row ipRecord, fam string, prio, tb uint32, applicable bool) error {
	who := fmt.Sprintf("%s policy rule priority %d table %d", fam, prio, tb)
	u.priorities[prio] = who
	if tb != 0 {
		u.tables[tb] = who
	}
	mask := uint32(math.MaxUint32)
	if row["fwmask"] != nil {
		var err error
		mask, err = row.number("fwmask")
		if err != nil {
			return conflict(ErrMarkInUse, who+" unreadable mask")
		}
	}
	value, markErr := row.number("fwmark")
	if row["fwmark"] != nil || row["fwmask"] != nil {
		used := mask
		if u.lanOnly && mask == math.MaxUint32 && markErr == nil {
			used = exactMarkBit(value)
		}
		u.useMask(used, fmt.Sprintf("%s mask %#x", who, mask))
	}
	if !applicable {
		return nil
	}
	if prio == 0 && tb == 255 && row.field("src") == allSources && len(row) == 4 && row["protocol"] != nil {
		i := 0
		if fam == "-6" {
			i = 1
		}
		u.local[i] = true
		return nil
	}
	// An ordinary positive match requiring another bit cannot match
	// our singly marked replies. Treat unknown selectors conservatively.
	if markErr == nil && value&mask != 0 && row["not"] == nil {
		return nil
	}
	if prio == 0 {
		return conflict(ErrPriorityInUse, who)
	}
	u.before = min(u.before, prio)
	return nil
}

func (u *inventory) localError(i int) error {
	if !u.local[i] {
		return conflict(ErrPriorityInUse, familyArg(i == 1)+" missing unrestricted local rule at priority 0")
	}
	return nil
}
func (u *inventory) familyError(i int) error {
	if err := u.localError(i); err != nil {
		return err
	}
	if !u.unicast[i] {
		return conflict(ErrNoRoute, familyArg(i == 1)+" no unicast routes")
	}
	return nil
}

type targetGroup struct {
	lan      bool
	device   string
	protocol string
	targets  []netip.AddrPort
}

func (c Config) groups() []targetGroup {
	out := make([]targetGroup, 0, len(c.Forwarded))
	out = append(out, targetGroup{false, "", tcpProtocol, c.DedicatedTCP}, targetGroup{false, "", udpProtocol, c.DedicatedUDP})
	for _, f := range c.Forwarded {
		out = append(out, targetGroup{true, f.Interface, tcpProtocol, f.TCP}, targetGroup{true, f.Interface, udpProtocol, f.UDP})
	}
	return out
}

func (u *inventory) targetConflict(c Config) error {
	for _, group := range c.groups() {
		for _, ap := range group.targets {
			if err := u.blocked[endpoint{group.protocol, ap}]; err != nil {
				return err
			}
		}
	}
	return nil
}

// A multi-bit exact value cannot equal a single-bit socket tag.
func exactMarkBit(value uint32) uint32 {
	if value&(value-1) == 0 {
		return value
	}
	return 0
}

func (c Config) resources() Resources {
	return Resources{Table: c.Table, Priority: c.Priority, MarkBit: c.MarkBit, LANMark: c.LANMark}
}

func (c Config) lanMark() uint32 {
	if c.LANMark != 0 {
		return c.LANMark
	}
	return c.MarkBit
}
func (r Resources) socketMark(lan string) uint32 {
	if lan != "" && r.LANMark != 0 {
		return r.LANMark
	}
	return r.MarkBit
}
