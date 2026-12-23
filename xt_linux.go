//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/djylb/sourcereturn/netown"

	"github.com/mdlayher/netlink"
)

const (
	xtAdd         = "add"
	xtDelete      = "del"
	xtMangle      = "mangle"
	xtNAT         = "nat"
	xtPre         = "PREROUTING"
	xtOut         = "OUTPUT"
	xtPost        = "POSTROUTING"
	xtForward     = "FORWARD"
	skipDNAT      = "-m conntrack --ctstate DNAT -j RETURN"
	restoreSocket = "-m socket --transparent --restore-skmark "
)

func xtTool(suffix string, v6 bool) string {
	name := "iptables"
	if v6 {
		name = "ip6tables"
	}
	if suffix == defaultSuffix {
		return name
	}
	return name + suffix
}

func (c Config) xtAvailable(suffix string) bool {
	for i, route := range []int{returnRoute, returnRoute6} {
		v6 := i == 1
		if !c.wants(route) {
			continue
		}
		for _, op := range []string{"-save", "-restore"} {
			if _, err := exec.LookPath(xtTool(suffix, v6) + op); err != nil {
				return false
			}
		}
	}
	return true
}

// Use the native writer for native rules, including mixed installations.
// Otherwise pin the active variant when the distribution provides it.
func (c Config) chooseFirewall(ctx context.Context) string {
	if !c.lanOnly() || c.Firewall != "" {
		return c.Firewall
	}
	v4, _ := os.ReadFile("/proc/net/ip_tables_names")
	v6, _ := os.ReadFile("/proc/net/ip6_tables_names")
	if _, err := exec.LookPath("nft"); err == nil {
		tables, e := netown.Command(ctx, "", "nft", "list", "tables")
		if e == nil && (strings.TrimSpace(tables) != "" || len(v4)+len(v6) == 0) {
			return ""
		}
	}
	if len(v4)+len(v6) > 0 && c.xtAvailable(legacySuffix) {
		return legacySuffix
	}
	if c.xtAvailable(defaultSuffix) {
		version, _ := netown.Command(ctx, "", xtTool(defaultSuffix, !c.wants(returnRoute))+"-save", "--version")
		if strings.Contains(version, "nf_tables") && c.xtAvailable(compatSuffix) {
			return compatSuffix
		}
		if strings.Contains(version, "legacy") && c.xtAvailable(legacySuffix) {
			return legacySuffix
		}
		return defaultSuffix
	}
	for _, suffix := range []string{compatSuffix, legacySuffix} {
		if c.xtAvailable(suffix) {
			return suffix
		}
	}
	return ""
}

type xtChain struct {
	table, hook, name, jump string
	rules                   []string
}

func (e lanEndpoint) xtMatch(in bool) string {
	dir, dev := "d", "o"
	if in {
		dir, dev = "s", "i"
	}
	return fmt.Sprintf("-%s %s/%d -%s %s -p %s -m %s --%sport %d ", dir, e.target.Addr(), e.target.Addr().BitLen(), dev, e.device, e.protocol, e.protocol, dir, e.target.Port())
}

func (p *ipSourceObjects) xtPlan(v6 bool) []xtChain {
	chains := []xtChain{{table: xtMangle, hook: xtPre, rules: []string{skipDNAT}}, {table: xtMangle, hook: xtOut}, {table: xtMangle, hook: xtForward, rules: []string{skipDNAT}}, {table: xtNAT, hook: xtPre}, {table: xtNAT, hook: xtOut}, {table: xtNAT, hook: xtPost}}
	for i := range chains {
		c := &chains[i]
		c.name = fmt.Sprintf("SR%s%d", p.token[:16], i)
		c.jump = "-m comment --comment " + p.token + " -j " + c.name
	}
	tag := fmt.Sprintf("%#x", p.cfg.lanMark())
	accept := "-m mark --mark " + tag + " -j ACCEPT"
	for _, f := range p.cfg.Forwarded {
		icmp, types := "icmp -m icmp --icmp-type ", []string{"3", "11", "12"}
		if v6 {
			icmp, types = "ipv6-icmp -m icmp6 --icmpv6-type ", []string{"1", "2", "3", "4"}
		}
		for _, typ := range types {
			chains[0].rules = append(chains[0].rules, "-i "+f.Interface+" -p "+icmp+typ+" "+restoreSocket+accept)
		}
	}
	p.lanPlan(func(lanStep) {}, func(step lanStep, e lanEndpoint) {
		if e.target.Addr().Is6() != v6 {
			return
		}
		match := e.xtMatch(step.incoming())
		member := "-m set --match-set " + e.set
		if step.incoming() && e.protocol == udpProtocol {
			match += member + " dst,dst "
		}
		switch step {
		case guardLate:
			chains[0].rules = append(chains[0].rules, match+restoreSocket+accept, match+"-j DROP")
		case guardReverse:
			chains[2].rules = append(chains[2].rules, match+member+" src,src -j DROP")
		case protectInput:
			chains[3].rules = append(chains[3].rules, match+accept)
		case protectOutput:
			chains[4].rules = append(chains[4].rules, match+accept)
		case restoreInput:
			// Datagrams terminated in the early socket guard at this hook.
			if e.protocol == tcpProtocol {
				chains[0].rules = append(chains[0].rules, match+restoreSocket+accept, match+member+" dst,dst -m socket --transparent -j MARK --set-xmark "+tag+"/0xffffffff", match+member+" dst,dst "+accept)
			}
		case restoreOutput:
			chains[1].rules = append(chains[1].rules, match+accept)
		case protectSource:
			chains[5].rules = append(chains[5].rules, match+accept)
		}
	})
	return chains
}

type chainState struct {
	previous                    []string
	present, jump, first, empty bool
}

func (p *ipSourceObjects) inspectChain(raw string, c *xtChain, v6 bool, i int, op string) (chainState, error) {
	s, err := c.inspect(raw)
	if err == nil || p.previous == nil {
		return s, err
	}
	old := p.previous.xtPlan(v6)[i]
	s, err = old.inspect(raw)
	if err == nil {
		if op == xtDelete {
			*c = old
		} else {
			s.previous = old.rules
			s.empty = true
		}
	}
	return s, err
}

func (c xtChain) inspect(raw string) (chainState, error) {
	var found chainState
	var rules []string
	var table string
	pos := 0
	for line := range strings.Lines(raw) {
		line = strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(line, "*"); ok {
			table = name
		}
		if table != c.table {
			continue
		}
		switch {
		case strings.HasPrefix(line, ":"+c.name+" "):
			found.present = true
		case strings.HasPrefix(line, "-A "+c.name+" "):
			rules = append(rules, strings.TrimPrefix(line, "-A "+c.name+" "))
		case strings.HasPrefix(line, "-A "+c.hook+" "):
			pos++
			if line == "-A "+c.hook+" "+c.jump && !found.jump {
				found.jump = true
				found.first = pos == 1
				continue
			}
			fallthrough
		default:
			if strings.Contains(line, "-j "+c.name) || strings.Contains(line, "-g "+c.name) {
				return found, conflict(ErrOwnerConflict, c.name)
			}
		}
	}
	found.empty = found.present && len(rules) == 0 && len(c.rules) > 0
	if found.present && !found.empty && !slices.Equal(rules, c.rules) {
		return found, conflict(ErrOwnerConflict, c.name+" contents")
	}
	return found, nil
}

func (c xtChain) render(b *strings.Builder, s chainState, remove bool) {
	if s.jump && (remove || !s.first) {
		fmt.Fprintf(b, "-D %s %s\n", c.hook, c.jump)
	}
	if remove {
		if s.present {
			if !s.empty {
				for _, r := range c.rules {
					fmt.Fprintf(b, "-D %s %s\n", c.name, r)
				}
			}
			fmt.Fprintf(b, "-X %s\n", c.name)
		}
		return
	}
	if !s.present {
		fmt.Fprintf(b, "-N %s\n", c.name)
	}
	for _, r := range s.previous {
		fmt.Fprintf(b, "-D %s %s\n", c.name, r)
	}
	if !s.present || s.empty {
		for _, r := range c.rules {
			fmt.Fprintf(b, "-A %s %s\n", c.name, r)
		}
	}
	if !s.first {
		fmt.Fprintf(b, "-I %s 1 %s\n", c.hook, c.jump)
	}
}

func (p *ipSourceObjects) xtSnapshot() string { return p.cfg.Firewall + " " + p.token }

func (p *ipSourceObjects) xtFamily(ctx context.Context, v6 bool, op string, u *inventory) (int, error) {
	tool := xtTool(p.cfg.Firewall, v6)
	raw, err := netown.Command(ctx, "", tool+"-save")
	if err != nil {
		return 0, err
	}
	p.scanXT(raw, tool, u)
	if p.token == "" {
		return 0, nil
	}
	state := 0
	var disputed error
	var script strings.Builder
	var table string
	for i, c := range p.xtPlan(v6) {
		s, e := p.inspectChain(raw, &c, v6, i, op)
		if e != nil {
			if op != xtDelete {
				return 0, e
			}
			disputed = errors.Join(disputed, e)
			continue
		}
		if s.present {
			state++
		}
		if s.first && !s.empty {
			state++
		}
		if op == "" || op == xtAdd && s.first && !s.empty || op == xtDelete && !s.present {
			continue
		}
		if c.table != table {
			if table != "" {
				script.WriteString("COMMIT\n")
			}
			table = c.table
			fmt.Fprintf(&script, "*%s\n", table)
		}
		c.render(&script, s, op == xtDelete)
	}
	if script.Len() != 0 {
		script.WriteString("COMMIT\n")
		err = netown.RestoreTables(ctx, tool, script.String())
		if err == nil {
			p.acknowledge()
		}
	}
	return state, errors.Join(disputed, err)
}

func (p *ipSourceObjects) xtAction(ctx context.Context, op string, now *sourceInspection) error {
	var disputed error
	var count, want int
	var used *inventory
	if now != nil {
		used = now.used
	}
	if p.token != "" && op != xtDelete {
		cmd := setHeader
		if op == xtAdd {
			cmd = setCreate
		}
		n, err := p.xtSets(ctx, netlink.HeaderType(cmd))
		if err != nil {
			return err
		}
		count = n

		p.endpoints(func(lanEndpoint) { want++ })
	}
	if op == xtAdd && p.members != nil {
		p.members.mu.Lock()
		err := p.elements(ctx, p.members.keys)
		p.members.mu.Unlock()
		if err != nil {
			return err
		}
	}
	for i, route := range []int{returnRoute, returnRoute6} {
		if !p.cfg.wants(route) {
			continue
		}
		n, err := p.xtFamily(ctx, i == 1, op, used)
		if err != nil {
			if op != xtDelete {
				return err
			}
			disputed = errors.Join(disputed, err)
		}
		count += n
		if p.token != "" {
			const chainAndJump = 2
			want += chainAndJump * len(p.xtPlan(i == 1))
		}
	}
	if op == xtDelete {
		_, err := p.xtSets(ctx, setDestroy)
		return errors.Join(disputed, err)
	}
	if now != nil && count > 0 {
		if count == want {
			now.objects[returnNFT] = p.xtSnapshot()
		} else {
			now.partial = true
		}
	}
	return nil
}

func (p *ipSourceObjects) scanXT(raw, tool string, u *inventory) {
	if u == nil {
		return
	}
	netown.VisitSavedRules(raw, tool+"-save", func(line netown.RuleLine) {
		if p.token == "" || !strings.Contains(line.Text, p.token[:16]) {
			u.firewall(p.cfg, line)
		}
	})
}
