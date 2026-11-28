//go:build linux && !android

package sourcereturn

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	priorityField = "priority"
	tcpProtocol   = "tcp"
	markField     = "mark"
	markOption    = "--mark"
	routeKind     = "route"
)

type ipSourceObjects struct {
	cfg   Config
	token string
}

func (p *ipSourceObjects) name() string {
	return "sourcereturn_" + strconv.FormatUint(uint64(p.cfg.Table), 10)
}
func markArg(c Config) string { return fmt.Sprintf("%#x/%#x", c.MarkBit, c.MarkBit) }

type ipRecord map[string]json.RawMessage

func (r ipRecord) field(k string) string {
	return strings.Trim(string(r[k]), "\"")
}

// iproute2 releases can print symbolic or numeric names for UAPI enums.
func (r ipRecord) named(key, name, num string) bool {
	v := r.field(key)
	return v == name || v == num
}

func (r ipRecord) number(k string) (uint32, error) {
	n, err := strconv.ParseUint(r.field(k), 0, 32)
	return uint32(n), err
}

// Recognize explicit reads and set/clear operations with disjoint masks.
// Other operations, including a whole-mark copy, cannot be proven safe.
func nftMarkConflict(line string, bit uint32) bool {
	fields := strings.Fields(line)
	for i, t := range fields {
		if t == "xt" || t == "bpf" || t == "zone" && i > 0 && fields[i-1] == "ct" {
			return true
		}
		if t != markField {
			continue
		}
		// In a masked write the right side is scanned as its own mark.
		if i+4 < len(fields) && fields[i+1] == "set" && (fields[i+2] == "ct" || fields[i+2] == "meta") && fields[i+3] == markField {
			if i == 0 || fields[i-1] != fields[i+2] {
				return true
			}
			if fields[i+4] != "|" && fields[i+4] != "&" && fields[i+4] != "^" {
				return true
			}
			continue
		}
		if markExpressionConflict(fields, i, bit) {
			return true
		}
	}
	return false
}

// Inspect the operator and mask following one mark reference.
func markExpressionConflict(fields []string, i int, bit uint32) bool {
	if i+2 >= len(fields) {
		return true
	}
	mask, err := strconv.ParseUint(fields[i+2], 0, 32)
	if err != nil {
		return true
	}
	write := i > 1 && fields[i-2] == "set"
	var used uint32
	switch fields[i+1] {
	case "|":
		used = uint32(mask)
		if !write {
			// An OR in a comparison still reads the unforced bits.
			used = ^used
		}
	case "^":
		if !write {
			return true // a comparison observes every input bit
		}
		used = uint32(mask)
	case "&":
		used = uint32(mask)
		if write {
			used = ^used
		}
	default:
		return true
	}
	if i+3 < len(fields) && (fields[i+3] == "|" || fields[i+3] == "^" || fields[i+3] == "&") {
		return true
	}
	return used&bit != 0
}

func (c Config) wants(i int) bool {
	if i == returnNFT {
		return true
	}
	v6 := i == returnRule6 || i == returnRoute6
	return slices.ContainsFunc(c.DedicatedTargets, func(t netip.AddrPort) bool { return t.Addr().Is6() == v6 })
}
func familyArg(v6 bool) string {
	if v6 {
		return "-6"
	}
	return "-4"
}

func (p *ipSourceObjects) ipArgs(i int, verb string) []string {
	table := strconv.FormatUint(uint64(p.cfg.Table), 10)
	family := familyArg(i == returnRule6 || i == returnRoute6)
	if i == returnRule || i == returnRule6 {
		return []string{family, "rule", verb, priorityField, strconv.FormatUint(uint64(p.cfg.Priority), 10), "fwmark", markArg(p.cfg), "ipproto", tcpProtocol, "lookup", table, "protocol", p.protocol()}
	}
	// Include an instance-specific metric in the kernel route and in its
	// exact delete selector. Replacements with a different metric survive.
	metric, _ := strconv.ParseUint(p.token[:8], 16, 32)
	return []string{family, routeKind, verb, "local", "default", "dev", "lo", "table", table, "proto", "static", "metric", strconv.FormatUint(metric|1, 10)}
}

func (p *ipSourceObjects) protocol() string {
	owner, _ := strconv.ParseUint(p.token[8:10], 16, 8)
	return strconv.FormatUint(128+owner%128, 10)
}

func (p *ipSourceObjects) nftRules(yield func(string)) {
	bit := p.cfg.MarkBit
	for _, t := range p.cfg.DedicatedTargets {
		family := "ip"
		if t.Addr().Is6() {
			family = "ip6"
		}
		yield(fmt.Sprintf("ct direction original ct state new %s daddr %s tcp dport %d meta mark & %#x == %#x ct mark set ct mark | %#x", family, t.Addr(), t.Port(), bit, bit, bit))
		yield(fmt.Sprintf("ct direction reply %s saddr %s tcp sport %d ct mark & %#x == %#x meta mark set meta mark | %#x", family, t.Addr(), t.Port(), bit, bit, bit))
	}
}

func (p *ipSourceObjects) nftScript() string {
	name := p.name()
	lines := []string{
		fmt.Sprintf("create table inet %s { comment \"%s\"; }", name, p.token),
		fmt.Sprintf("add chain inet %s reply { type route hook output priority mangle; policy accept; }", name),
	}
	p.nftRules(func(rule string) { lines = append(lines, fmt.Sprintf("add rule inet %s reply %s", name, rule)) })
	return strings.Join(lines, "\n") + "\n"
}

// owns checks every attribute before accepting readback or recovering a
// create whose acknowledgement was lost. Extra rows/children are foreign.
func (p *ipSourceObjects) owns(i int, snapshot string) bool {
	if snapshot == "" {
		return false
	}
	if i == returnNFT {
		return p.ownsNFT(snapshot)
	}
	if !strings.HasPrefix(snapshot, familyArg(i == returnRule6 || i == returnRoute6)) {
		return false
	}
	var r ipRecord
	if json.Unmarshal([]byte(snapshot[2:]), &r) != nil {
		return false
	}
	table, err := r.number("table")
	if err != nil || table != p.cfg.Table {
		return false
	}
	delete(r, "table")
	if r.field("flags") == "[]" {
		delete(r, "flags")
	}
	if i == returnRoute || i == returnRoute6 {
		scopeOK := r.named("scope", "host", "254")
		dstOK := r.named("dst", "default", "0.0.0.0/0")
		if i == returnRoute6 {
			scopeOK = r.field("scope") == "" && r.field("pref") == "medium"
			dstOK = r.named("dst", "default", "::/0")
		}
		metric, _ := strconv.ParseUint(p.token[:8], 16, 32)
		got, e := r.number("metric")
		return e == nil && got == uint32(metric)|1 && len(r) == 6 &&
			r.named("type", "local", "2") && r.field("dev") == "lo" &&
			dstOK && r.named("protocol", "static", "4") &&
			scopeOK
	}
	mark, e := r.number("fwmark")
	if e != nil || mark != p.cfg.MarkBit {
		return false
	}
	mask, e := r.number("fwmask")
	if e != nil || mask != p.cfg.MarkBit {
		return false
	}
	priority, e := r.number(priorityField)
	return len(r) == 6 && (r.named("ipproto", tcpProtocol, "6") || r.field("ipproto") == "ipproto-6") && e == nil && priority == p.cfg.Priority && r.field("src") == "all" && r.field("protocol") == p.protocol()
}

func (p *ipSourceObjects) ownsNFT(snapshot string) bool {
	for line := range strings.Lines(snapshot) {
		switch fields := strings.Fields(line); {
		case len(fields) == 0:
			continue
		case fields[0] == "table" || fields[0] == "chain" || fields[0] == "ct":
			if _, err := nftHandle(line); err != nil {
				return false
			}
		}
	}
	head := fmt.Sprintf("table inet %s {\ncomment %q\nchain reply {\ntype route hook output priority mangle; policy accept;\n", p.name(), p.token)
	var want strings.Builder
	want.WriteString(head)
	p.nftRules(func(rule string) { want.WriteString(rule + "\n") })
	want.WriteString("}\n}\n")
	return normalizeNFT(snapshot) == normalizeNFT(want.String())
}

func nftHandle(line string) (uint64, error) {
	_, value, _ := strings.Cut(line, "# handle ")
	handle, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if err != nil || handle == 0 {
		return 0, fmt.Errorf("%w: invalid nft object handle", ErrConflict)
	}
	return handle, nil
}

func normalizeNFT(s string) string {
	var out strings.Builder
	for line := range strings.Lines(s) {
		line, _, _ = strings.Cut(line, "# handle ")
		previous := ""
		for token := range strings.FieldsSeq(line) {
			switch {
			case token == "==":
				// Equality is implicit in nft's compact rule syntax.
				continue
			case previous == "direction" && token == "original":
				token = "0"
			case previous == "direction" && token == "reply":
				token = "1"
			case previous == "state" && token == "new":
				// NFT_CTX_OUTPUT_NUMERIC_ALL includes numeric CT symbols.
				token = "8"
			case strings.HasPrefix(token, "0x"):
				if n, err := strconv.ParseUint(token, 0, 32); err == nil {
					token = strconv.FormatUint(n, 10)
				}
			case token == "-150;":
				token = "mangle;"
			case token == "or":
				token = "|"
			case token == "and":
				token = "&"
			}
			previous = token
			out.WriteString(token)
			out.WriteByte(' ')
		}
	}
	return out.String()
}

// An explicit DNAT rule to another socket is harmless. A map, dynamic
// redirect, address range, or unqualified target needs external isolation
// we cannot prove in the backend's namespace.
func (p *ipSourceObjects) dnatConflict(line string) bool {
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
				return slices.Contains(p.cfg.DedicatedTargets, ap)
			}
			addr, err := netip.ParseAddr(to)
			if err != nil {
				return true
			}
			return slices.ContainsFunc(p.cfg.DedicatedTargets, func(ap netip.AddrPort) bool { return ap.Addr() == addr })
		}
	}
	return false
}

// xtables uses --mark for matches and --set-xmark for masked writes.
// CONNMARK transfers need both masks: either side defaults to all bits.
func legacyMarkConflict(line string, bit uint32) bool {
	fields := strings.Fields(strings.ToLower(line))
	var marks bool
	for i := 0; i < len(fields); i++ {
		arg := fields[i]
		switch arg {
		case markField, "connmark":
			marks = true
		case "--restore-mark", "--save-mark":
			if !disjointTransfer(fields[i+1:], bit) {
				return true
			}
			marks = false
		case markOption, "--set-mark", "--set-xmark", "--tproxy-mark", "--and-mark", "--or-mark", "--xor-mark":
			if i+1 >= len(fields) {
				return true
			}
			i++
			v, m, qualified := strings.Cut(fields[i], "/")
			value, err := strconv.ParseUint(v, 0, 32)
			if err != nil {
				return true
			}
			mask := uint32(value)
			switch arg {
			case "--and-mark":
				mask = ^mask
			case "--or-mark", "--xor-mark":
			default:
				if !qualified {
					return true
				}
				n, e := strconv.ParseUint(m, 0, 32)
				if e != nil {
					return true
				}
				mask |= uint32(n)
			}
			if mask&bit != 0 {
				return true
			}
			marks = false
		default:
			if strings.Contains(arg, markField) || arg == "bpf" || arg == "--zone" {
				return true
			}
		}
	}
	return marks
}

func disjointTransfer(args []string, bit uint32) bool {
	var ct, nf bool
	for i, name := range args {
		if name != "--ctmask" && name != "--nfmask" {
			continue
		}
		if i+1 == len(args) {
			return false
		}
		mask, err := strconv.ParseUint(args[i+1], 0, 32)
		if err != nil || uint32(mask)&bit != 0 {
			return false
		}
		if name == "--ctmask" {
			ct = true
		} else {
			nf = true
		}
	}
	return ct && nf
}

func (p *ipSourceObjects) readNFT(raw string, now *sourceInspection) {
	var own strings.Builder
	inside := false
	var table, chain string
	for line := range strings.Lines(raw) {
		if strings.HasPrefix(line, "table ") {
			f := strings.Fields(line)
			const tableHeaderFields = 4 // table <family> <name> {
			inside = len(f) >= tableHeaderFields && f[1] == "inet" && f[2] == p.name()
			table, chain = "", ""
			if len(f) >= tableHeaderFields {
				table = ruleName(f[2])
			}
		}
		if inside {
			own.WriteString(line)
			if strings.HasPrefix(line, "}") {
				inside = false
			}
			continue
		}
		if now.conflict != nil {
			continue
		}
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "chain "); ok {
			word, _, _ := strings.Cut(name, " ")
			chain = ruleName(word)
		}
		// Handles are numeric; external rule bodies and comments stay local.
		handle := uint64(0)
		if _, number, ok := strings.Cut(line, "# handle "); ok {
			handle, _ = strconv.ParseUint(strings.TrimSpace(number), 10, 64)
		}
		if p.dnatConflict(line) {
			now.conflict = fmt.Errorf("%w: nft DNAT conflicts with dedicated backend (table %s chain %s handle %d)", ErrConflict, table, chain, handle)
		}
		if nftMarkConflict(line, p.cfg.MarkBit) {
			now.conflict = fmt.Errorf("%w: nft rule overlaps or obscures return mark (table %s chain %s handle %d)", ErrConflict, table, chain, handle)
		}
	}
	now.objects[returnNFT] = own.String()
}

// Only system object identifiers belong in diagnostics returned to callers.
func ruleName(s string) string {
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-.", r) {
			continue
		}
		return "?"
	}
	return s
}
