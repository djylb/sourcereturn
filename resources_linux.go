//go:build linux && !android

package sourcereturn

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/djylb/sourcereturn/netown"
)

// conflict returns a [CheckError] that also matches [ErrConflict].
func conflict(reason ReasonError, object string) error {
	return &CheckError{Reason: reason, Object: object, Err: ErrConflict}
}

// Collect all foreign users in one pass, including references to empty
// tables. An installed driver's private objects are compared separately,
// byte for byte, with its journal.
type inventory struct {
	*netown.Inventory

	blocked        map[endpoint]error
	proxied        string // a rule that assigns packets to a transparent proxy
	local, unicast [2]bool
}

func newInventory(res Reservations) *inventory {
	return &inventory{Inventory: netown.NewInventory(res), blocked: make(map[endpoint]error)}
}

// The LAN selector is an exact value, not a bit carried through foreign
// rules. Copies between packet and connection marks introduce no new
// values. Reserve constants and masked fields that could generate our tag.
func (u *inventory) selectLAN(only bool) {
	u.Exact = nil
	if only {
		u.Exact = exactMarkBit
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

func (u *inventory) firewall(c Config, rule netown.RuleLine) {
	who := rule.String()
	line := netown.WithoutComments(rule.Text, rule.Saved)
	if !rule.Saved && len(c.Forwarded) != 0 && earlierNAT(line) {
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
	if strings.Contains(strings.ToLower(line), "tproxy") {
		u.proxied = who
	}
	u.selectLAN(c.lanOnly())
	u.UseFirewall(rule)
}

func (u *inventory) choose(c Config, last Resources) (Resources, error) {
	var r Resources
	var err error
	if r.Table, err = u.SelectTable(c.Table, last.Table); err != nil {
		return r, err
	}
	if r.Priority, err = u.SelectPriority(c.Priority, last.Priority); err != nil {
		return r, err
	}
	if c.LANMark != 0 {
		if err = u.MarkError(c.LANMark); err != nil {
			return r, err
		}
	}
	r.MarkBit, err = u.SelectMark(c.MarkBit, last.MarkBit)
	if err == nil && len(c.Forwarded) > 0 && (!c.lanOnly() || c.LANMark != 0) {
		// A reverse lookup on marked LAN input has iif lo. Its mark
		// must not match the local service rule, even with strict RPF.
		copyUsed := *u.Inventory
		copyUsed.UseMask(r.MarkBit, "local route")
		r.LANMark, err = copyUsed.SelectMark(c.LANMark, last.LANMark)
	}
	return r, err
}

func (u *inventory) rule(row netown.RoutingRecord, fam string, prio, tb uint32, applicable bool) error {
	who, err := u.UseRule(fam, prio, tb, row)
	if err != nil {
		return err
	}
	value, mask, markErr := row.Mark()
	if !applicable {
		return nil
	}
	if prio == 0 && tb == 255 && row.Field("src") == allSources && len(row) == 4 && row["protocol"] != nil {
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
	u.Before = min(u.Before, prio)
	return nil
}

func (u *inventory) localError(i int) error {
	if !u.local[i] {
		return conflict(ErrPriorityInUse, netown.FamilyArg(i == 1)+" missing unrestricted local rule at priority 0")
	}
	return nil
}
func (u *inventory) familyError(i int) error {
	if err := u.localError(i); err != nil {
		return err
	}
	if !u.unicast[i] {
		return conflict(ErrNoRoute, netown.FamilyArg(i == 1)+" no unicast routes")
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
