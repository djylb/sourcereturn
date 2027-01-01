//go:build linux && !android

package sourcereturn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/djylb/sourcereturn/netown"
)

const (
	setWord             = "set"
	ownerBase           = 128
	destinationPriority = -199
	sourcePriority      = -199
	inputName           = "iifname"
	outputName          = "oifname"
	localName           = "local"
	allSources          = "all"
	routeKind           = "route"
)

type ipSourceObjects struct {
	previous *ipSourceObjects
	wrote    *bool
	indices  map[string]int
	members  *lanMembers
	cfg      Config
	token    string
	direct   bool // without the transparent proxy expression
}

func (p *ipSourceObjects) acknowledge() {
	if p.wrote != nil {
		*p.wrote = true
	}
}

func (p *ipSourceObjects) name() string {
	return "sourcereturn_" + strconv.FormatUint(uint64(p.cfg.Table), 10)
}

func (c Config) wants(i int) bool {
	if i == returnNFT {
		return true
	}
	v6 := isV6(i)
	lan := slices.ContainsFunc(c.Forwarded, func(f Forwarded) bool { return hasFamily(f.TCP, v6) || hasFamily(f.UDP, v6) })
	if i == returnLAN || i == returnLAN6 {
		return lan
	}
	return (i == returnRoute || i == returnRoute6) && lan || hasFamily(c.DedicatedTCP, v6) || hasFamily(c.DedicatedUDP, v6)
}

func hasFamily(targets []netip.AddrPort, v6 bool) bool {
	return slices.ContainsFunc(targets, func(t netip.AddrPort) bool { return t.Addr().Is6() == v6 })
}

func isV6(i int) bool { return i == returnRule6 || i == returnRoute6 || i == returnLAN6 }

func (p *ipSourceObjects) ownerProtocol() uint8 {
	owner, _ := strconv.ParseUint(p.token[8:10], 16, 8)
	return ownerBase + uint8(owner%ownerBase)
}

// metric is the part of the token that a route can hold.
func (p *ipSourceObjects) metric() uint32 {
	metric, _ := strconv.ParseUint(p.token[:8], 16, 32)
	return uint32(metric) | 1
}

func nftFamily(t netip.AddrPort) string {
	if t.Addr().Is6() {
		return "ip6"
	}
	return "ip"
}

func (p *ipSourceObjects) nftRules(yield func(string)) {
	bit := p.cfg.MarkBit
	for _, t := range p.cfg.DedicatedTCP {
		family := nftFamily(t)
		yield(fmt.Sprintf("ct direction original ct state new %s daddr %s tcp dport %d meta mark & %#x == %#x ct mark set ct mark | %#x", family, t.Addr(), t.Port(), bit, bit, bit))
		yield(fmt.Sprintf("ct direction reply %s saddr %s tcp sport %d ct mark & %#x == %#x meta mark set meta mark | %#x", family, t.Addr(), t.Port(), bit, bit, bit))
	}
	for _, port := range udpPorts(nil, p.cfg.DedicatedUDP) {
		for _, selector := range port.selectors() {
			yield(fmt.Sprintf("%s fib saddr type local meta mark set meta mark | %#x", selector, bit))
		}
	}
}

// A missed mark or changed policy route must not send a dedicated
// listener's replies out through an ordinary interface.
func (p *ipSourceObjects) guards(yield func(string)) {
	for _, t := range p.cfg.DedicatedTCP {
		family := nftFamily(t)
		yield(fmt.Sprintf(`oifname != "lo" %s saddr %s tcp sport %d drop`, family, t.Addr(), t.Port()))
	}
}

// Render installation and ownership verification from the same ordered plan.
func (p *ipSourceObjects) chains(chain func(string, string), rule func(string)) {
	chain("reply", "type route hook output priority mangle; policy accept;")
	p.nftRules(rule)
	chain("protect", guardHook)
	p.guards(rule)
	p.lanRules(chain, rule)
}

func (p *ipSourceObjects) sets(yield func(string, string)) {
	p.endpoints(func(e lanEndpoint) {
		addr := "ipv4_addr"
		if e.target.Addr().Is6() {
			addr = "ipv6_addr"
		}
		yield(e.set, "type "+addr+" . inet_service; flags timeout;")
	})
}

func (p *ipSourceObjects) nftScript() string {
	name := p.name()
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", name, p.token)
	p.sets(func(set, body string) { fmt.Fprintf(&b, "add set inet %s %s { %s }\n", name, set, body) })
	var current string
	p.chains(func(chain, hook string) {
		current = chain
		fmt.Fprintf(&b, "add chain inet %s %s { %s }\n", name, chain, hook)
	}, func(rule string) { fmt.Fprintf(&b, "add rule inet %s %s %s\n", name, current, rule) })
	return b.String()
}

// owns checks every attribute before accepting readback or recovering a
// create whose acknowledgement was lost. Extra rows/children are foreign.
func (p *ipSourceObjects) owns(i int, snapshot string) bool {
	if snapshot == "" {
		return false
	}
	if i == returnNFT {
		if p.cfg.Firewall != "" {
			return snapshot == p.xtSnapshot()
		}
		return p.ownsNFT(snapshot)
	}
	return p.ownsRows(i, snapshot, false)
}

// remains recognizes a part of the LAN rules, a part of the private chains
// and a table that somebody flushed.
func (p *ipSourceObjects) remains(i int, recorded, current string) bool {
	switch {
	case i >= returnLAN:
		return p.ownsRows(i, current, true)
	case i != returnNFT:
		return false
	case p.cfg.Firewall != "":
		return current == partialChains
	}
	return netown.FlushedTable(recorded, current)
}

func (p *ipSourceObjects) ownsRows(i int, snapshot string, subset bool) bool {
	names := p.interfaces(i)
	for line := range strings.Lines(snapshot) {
		found := slices.IndexFunc(names, func(name string) bool { return p.ownsRow(i, line, name) })
		if found < 0 {
			return false
		}
		names = slices.Delete(names, found, found+1)
	}
	return subset || len(names) == 0
}

func (p *ipSourceObjects) ownsRow(i int, snapshot, name string) bool {
	if !strings.HasPrefix(snapshot, netown.FamilyArg(isV6(i))) {
		return false
	}
	var r netown.RoutingRecord
	if json.Unmarshal([]byte(snapshot[2:]), &r) != nil {
		return false
	}
	table, err := r.Number("table")
	if err != nil || table != p.cfg.Table {
		return false
	}
	delete(r, "table")
	if r.Field("flags") == "[]" {
		delete(r, "flags")
	}
	if i == returnRoute || i == returnRoute6 {
		scopeOK := r.Named("scope", "host", "254")
		dstOK := r.Named("dst", "default", "0.0.0.0/0")
		if i == returnRoute6 {
			scopeOK = r.Field("scope") == "" && r.Field("pref") == "medium"
			dstOK = r.Named("dst", "default", "::/0")
		}
		got, e := r.Number("metric")
		return e == nil && got == p.metric() && len(r) == 6 &&
			r.Named("type", localName, "2") && r.Field("dev") == "lo" &&
			dstOK && r.Named("protocol", "static", "4") &&
			scopeOK
	}
	return p.ownsRule(i, r, name)
}

// carries reports whether a row in an own table or with the own priority
// was written by this owner, altered or not. Another program can use the
// same numbers. Its rows are foreign and do not hinder the own cleanup.
func (p *ipSourceObjects) carries(i int, row netown.RoutingRecord) bool {
	if i == returnRoute {
		metric, err := row.Number("metric")
		return err == nil && metric == p.metric()
	}
	mark, err := row.Number("fwmark")
	return err == nil && (mark == p.cfg.MarkBit || mark == p.cfg.lanMark()) && row.Field("protocol") == strconv.Itoa(int(p.ownerProtocol()))
}

func (p *ipSourceObjects) ownsRule(i int, r netown.RoutingRecord, name string) bool {
	if name != "" {
		if r.Field("iif") != name {
			return false
		}
		delete(r, "iif")
	}
	mark, e := r.Number("fwmark")
	want := p.cfg.MarkBit
	if i >= returnLAN {
		want = p.cfg.lanMark()
	}
	if e != nil || mark != want {
		return false
	}
	if i == returnLAN || i == returnLAN6 {
		if r["fwmask"] != nil {
			return false
		}
	} else {
		mask, maskErr := r.Number("fwmask")
		if maskErr != nil || mask != p.cfg.MarkBit {
			return false
		}
		delete(r, "fwmask")
	}
	priority, e := r.Number(netown.PriorityField)
	return len(r) == 4 && e == nil && priority == p.cfg.Priority && r.Field("src") == allSources && r.Field("protocol") == strconv.Itoa(int(p.ownerProtocol()))
}

func (p *ipSourceObjects) ownsNFT(snapshot string) bool {
	if !netown.NFTHandles(snapshot) {
		return false
	}
	if p.matches(snapshot) {
		return true
	}
	plain := *p
	plain.direct = true
	return p.assigns() && plain.matches(snapshot)
}

// signed recognizes an own table whose rules another version planned.
func (p *ipSourceObjects) signed(snapshot string) bool {
	head, rest, _ := strings.Cut(snapshot, "\n")
	comment, _, _ := strings.Cut(rest, "\n")
	return p.cfg.Firewall == "" && netown.NFTHandles(snapshot) && strings.HasPrefix(head, "table inet "+p.name()+" {") && strings.TrimSpace(comment) == fmt.Sprintf("comment %q", p.token)
}

func (p *ipSourceObjects) matches(snapshot string) bool {
	var want strings.Builder
	fmt.Fprintf(&want, "table inet %s {\ncomment %q\n", p.name(), p.token)
	p.sets(func(set, body string) { fmt.Fprintf(&want, "set %s { %s }\n", set, strings.ReplaceAll(body, ";", "")) })
	p.chains(func(name, hook string) {
		if name != "reply" {
			want.WriteString("}\n")
		}
		fmt.Fprintf(&want, "chain %s {\n%s\n", name, hook)
	}, func(rule string) { want.WriteString(rule + "\n") })
	want.WriteString("}\n}\n")
	return netown.NormalizeNFT(snapshot) == netown.NormalizeNFT(want.String())
}

// An explicit DNAT rule to another socket is harmless. A map, dynamic
// redirect, address range, or unqualified target needs external isolation
// we cannot prove in the backend's namespace.
func (e endpoint) dnatConflict(line string) bool {
	args := strings.Fields(strings.ToLower(line))
	for i, word := range args {
		switch word {
		case "redirect":
			return true
		case "dnat":
			if i > 0 && args[i-1] == "status" {
				continue
			}
			to := ""
			for j := i + 1; j+1 < len(args); j++ {
				if args[j] == "to" || args[j] == "--to-destination" {
					to = args[j+1]
					break
				}
			}
			ap, err := netip.ParseAddrPort(to)
			if err == nil {
				if e.protocol == udpProtocol {
					return ap.Addr().BitLen() == e.target.Addr().BitLen() && ap.Port() == e.target.Port()
				}
				return ap == e.target
			}
			addr, err := netip.ParseAddr(to)
			if err != nil {
				return true
			}
			if e.protocol == udpProtocol {
				return addr.BitLen() == e.target.Addr().BitLen()
			}
			return e.target.Addr() == addr
		}
	}
	return false
}

func (p *ipSourceObjects) readNFT(raw string, now *sourceInspection) {
	if now.used == nil {
		now.used = newInventory(p.cfg.Reserved)
	}
	var own, guard strings.Builder
	netown.VisitRules(raw, func(line netown.RuleLine) {
		switch {
		case line.Family != "inet":
		case p.cfg.Table != 0 && line.Table == p.name():
			own.WriteString(line.Text)
			return
		case line.Table == guardName:
			guard.WriteString(line.Text)
		default:
			reserveNamed(now.used, line.Table)
		}
		now.used.firewall(p.cfg, line)
	})
	if p.cfg.Table != 0 && now.conflict == nil {
		now.conflict = errors.Join(now.used.MarkError(p.cfg.MarkBit), now.used.MarkError(p.cfg.LANMark), now.used.targetConflict(p.cfg))
	}
	now.objects[returnNFT] = own.String()
	now.guard = guard.String()
}

// A private table of another instance names its routing table.
func reserveNamed(u *inventory, name string) {
	if id, ok := strings.CutPrefix(name, "sourcereturn_"); ok {
		if n, err := strconv.ParseUint(id, 10, 32); err == nil {
			u.Tables[uint32(n)] = "nft table " + name
		}
	}
}
