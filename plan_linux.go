//go:build linux && !android

package sourcereturn

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	destinationPriority = -180
	sourcePriority      = 90
	inputName           = "iifname"
	outputName          = "oifname"
	localName           = "local"
	allSources          = "all"
	priorityField       = "priority"
	markField           = "mark"
	markOption          = "--mark"
	routeKind           = "route"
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

// Comments are metadata, not mark expressions or destination translations.
// Keep every real token (including tokens after an iptables comment) and
// remove only a complete quoted or single-word comment value. Incomplete output stays
// unchanged so the existing conservative checks still reject it.
func withoutRuleComments(line string, legacy bool) string {
	if !strings.Contains(line, "comment") {
		return line
	}
	keyword := "comment"
	if legacy {
		keyword = "--comment"
	}
	var out strings.Builder
	last := 0
	for i := 0; i < len(line); {
		if ruleSpace(line[i]) {
			i++
			continue
		}
		if line[i] == '"' {
			i = quotedRuleTokenEnd(line, i)
			if i < 0 {
				return line
			}
			continue
		}
		start := i
		for i < len(line) && !ruleSpace(line[i]) {
			i++
		}
		if line[start:i] != keyword {
			continue
		}
		i = ruleCommentValueEnd(line, i)
		if i < 0 {
			return line
		}
		out.WriteString(line[last:start])
		last = i
	}
	if last == 0 {
		return line
	}
	out.WriteString(line[last:])
	return out.String()
}

func ruleSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

func quotedRuleTokenEnd(line string, start int) int {
	for i := start + 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

func ruleCommentValueEnd(line string, i int) int {
	for i < len(line) && ruleSpace(line[i]) {
		i++
	}
	if i == len(line) {
		return -1
	}
	if line[i] == '"' {
		return quotedRuleTokenEnd(line, i)
	}
	for i < len(line) && !ruleSpace(line[i]) {
		i++
	}
	return i
}

// Recognize explicit reads and set/clear operations with disjoint masks.
// Other operations, including a whole-mark copy, cannot be proven safe.
func nftMarkMask(line string) uint32 {
	var mask uint32
	fields := strings.Fields(line)
	for i, t := range fields {
		if t == "xt" || t == "bpf" || t == "zone" && i > 0 && fields[i-1] == "ct" {
			return math.MaxUint32
		}
		if t != markField {
			continue
		}
		// In a masked write the right side is scanned as its own mark.
		if i+4 < len(fields) && fields[i+1] == "set" && (fields[i+2] == "ct" || fields[i+2] == "meta") && fields[i+3] == markField {
			if i == 0 || fields[i-1] != fields[i+2] {
				return math.MaxUint32
			}
			if fields[i+4] != "|" && fields[i+4] != "&" && fields[i+4] != "^" {
				return math.MaxUint32
			}
			continue
		}
		mask |= markExpressionMask(fields, i)
	}
	return mask
}

// Inspect the operator and mask following one mark reference.
func markExpressionMask(fields []string, i int) uint32 {
	if i+2 >= len(fields) {
		return math.MaxUint32
	}
	mask, err := strconv.ParseUint(fields[i+2], 0, 32)
	if err != nil {
		return math.MaxUint32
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
			return math.MaxUint32 // a comparison observes every input bit
		}
		used = uint32(mask)
	case "&":
		used = uint32(mask)
		if write {
			used = ^used
		}
	default:
		return math.MaxUint32
	}
	// Masked replacement: preserve every bit outside both operands.
	if write && fields[i+1] == "&" && i+4 < len(fields) && (fields[i+3] == "|" || fields[i+3] == "^") {
		value, e := strconv.ParseUint(fields[i+4], 0, 32)
		if e != nil {
			return math.MaxUint32
		}
		used |= uint32(value)
		i += 2
	}
	if i+3 < len(fields) && (fields[i+3] == "|" || fields[i+3] == "^" || fields[i+3] == "&") {
		return math.MaxUint32
	}
	return used
}

func (c Config) wants(i int) bool {
	if i == returnNFT {
		return true
	}
	v6 := isV6(i)
	lan := hasFamily(c.Forwarded.TCP, v6) || hasFamily(c.Forwarded.UDP, v6)
	if i == returnLAN || i == returnLAN6 {
		return lan
	}
	return (i == returnRoute || i == returnRoute6) && lan || hasFamily(c.DedicatedTCP, v6) || hasFamily(c.DedicatedUDP, v6)
}

func hasFamily(targets []netip.AddrPort, v6 bool) bool {
	return slices.ContainsFunc(targets, func(t netip.AddrPort) bool { return t.Addr().Is6() == v6 })
}

func familyArg(v6 bool) string {
	if v6 {
		return "-6"
	}
	return "-4"
}

func isV6(i int) bool { return i == returnRule6 || i == returnRoute6 || i == returnLAN6 }

func (p *ipSourceObjects) ruleInterface(i int) string {
	if i == returnLAN || i == returnLAN6 {
		return p.cfg.Forwarded.Interface
	}
	if p.cfg.Forwarded.Interface != "" {
		return "lo"
	}
	return ""
}

func (p *ipSourceObjects) ipArgs(i int, verb string) []string {
	table := strconv.FormatUint(uint64(p.cfg.Table), 10)
	family := familyArg(isV6(i))
	if i != returnRoute && i != returnRoute6 {
		// The bit is exclusive across protocols. A live UDP update must
		// also route its ICMP errors without replacing an active TCP rule.
		args := []string{family, "rule", verb, priorityField, strconv.FormatUint(uint64(p.cfg.Priority), 10), "fwmark", markArg(p.cfg), "lookup", table, "protocol", p.protocol()}
		if name := p.ruleInterface(i); name != "" {
			args = append(args, "iif", name)
		}
		return args
	}
	// Include an instance-specific metric in the kernel route and in its
	// exact delete selector. Replacements with a different metric survive.
	metric, _ := strconv.ParseUint(p.token[:8], 16, 32)
	return []string{family, routeKind, verb, localName, "default", "dev", "lo", "table", table, "proto", "static", "metric", strconv.FormatUint(metric|1, 10)}
}

func (p *ipSourceObjects) protocol() string {
	owner, _ := strconv.ParseUint(p.token[8:10], 16, 8)
	return strconv.FormatUint(128+owner%128, 10)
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
	f := p.cfg.Forwarded
	if f.Interface == "" {
		return
	}
	bit := p.cfg.MarkBit
	// The socket lookup includes both endpoints, protocol and ingress device.
	// It remains valid before the first UDP send and after conntrack expiry.
	// Commit an identity NAT binding before conventional redirect and
	// masquerade rules. An accept verdict would still run later chains.
	for _, stage := range []struct{ name, hook, device, match, action string }{
		{"receive", "type filter hook prerouting priority -190", inputName, "s", ""},
		{"incoming", fmt.Sprintf("type nat hook prerouting priority %d", destinationPriority), inputName, "s", "dnat %s to %s daddr"},
		{"outgoing", fmt.Sprintf("type nat hook output priority %d", destinationPriority), outputName, "d", "dnat %s to %s daddr"},
		{"source", fmt.Sprintf("type nat hook postrouting priority %d", sourcePriority), outputName, "d", "snat %s to %s saddr"},
	} {
		chain(stage.name, stage.hook+"; policy accept;")
		for _, g := range p.cfg.groups() {
			if !g.lan {
				continue
			}
			for _, ap := range g.targets {
				family := nftFamily(ap)
				match := fmt.Sprintf("%s %q %s %saddr %s %s %sport %d", stage.device, f.Interface, family, stage.match, ap.Addr(), g.protocol, stage.match, ap.Port())
				if stage.action == "" {
					rule(fmt.Sprintf("%s socket transparent 1 socket mark & %#x == %#x meta mark set meta mark | %#x", match, bit, bit, bit))
				} else {
					rule(fmt.Sprintf("%s meta mark & %#x == %#x %s", match, bit, bit, fmt.Sprintf(stage.action, family, family)))
				}
			}
		}
	}
}

func (p *ipSourceObjects) nftScript() string {
	name := p.name()
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", name, p.token)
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
		return p.ownsNFT(snapshot)
	}
	if !strings.HasPrefix(snapshot, familyArg(isV6(i))) {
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
			r.named("type", localName, "2") && r.field("dev") == "lo" &&
			dstOK && r.named("protocol", "static", "4") &&
			scopeOK
	}
	if name := p.ruleInterface(i); name != "" {
		if r.field("iif") != name {
			return false
		}
		delete(r, "iif")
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
	return len(r) == 5 && e == nil && priority == p.cfg.Priority && r.field("src") == allSources && r.field("protocol") == p.protocol()
}

func nftHandles(snapshot string) bool {
	for line := range strings.Lines(snapshot) {
		switch fields := strings.Fields(line); {
		case len(fields) == 0:
			continue
		case fields[0] == "table" || fields[0] == "chain" || fields[0] == "ct" || fields[0] == inputName || fields[0] == outputName || fields[0] == "meta" || fields[0] == "icmp" || fields[0] == "icmpv6":
			if _, err := nftHandle(line); err != nil {
				return false
			}
		}
	}
	return true
}
func (p *ipSourceObjects) ownsNFT(snapshot string) bool {
	if !nftHandles(snapshot) {
		return false
	}
	var want strings.Builder
	fmt.Fprintf(&want, "table inet %s {\ncomment %q\n", p.name(), p.token)
	p.chains(func(name, hook string) {
		if name != "reply" {
			want.WriteString("}\n")
		}
		fmt.Fprintf(&want, "chain %s {\n%s\n", name, hook)
	}, func(rule string) { want.WriteString(rule + "\n") })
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
			case previous == "nfproto" && token == ipv4Name, previous == "type" && token == localName:
				token = "2"
			case previous == "nfproto" && token == ipv6Name:
				token = "10"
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

// xtables uses --mark for matches and --set-xmark for masked writes.
// CONNMARK transfers need both masks: either side defaults to all bits.
func legacyMarkMask(line string) uint32 {
	fields := strings.Fields(strings.ToLower(line))
	var marks bool
	var used uint32
	for i := 0; i < len(fields); i++ {
		arg := fields[i]
		switch arg {
		case markField, "connmark":
			marks = true
		case "--restore-mark", "--save-mark":
			used |= transferMask(fields[i+1:])
			marks = false
		case markOption, "--set-mark", "--set-xmark", "--tproxy-mark", "--and-mark", "--or-mark", "--xor-mark":
			if i+1 >= len(fields) {
				return math.MaxUint32
			}
			i++
			v, m, qualified := strings.Cut(fields[i], "/")
			value, err := strconv.ParseUint(v, 0, 32)
			if err != nil {
				return math.MaxUint32
			}
			mask := uint32(value)
			switch arg {
			case "--and-mark":
				mask = ^mask
			case "--or-mark", "--xor-mark":
			default:
				if !qualified {
					return math.MaxUint32
				}
				n, e := strconv.ParseUint(m, 0, 32)
				if e != nil {
					return math.MaxUint32
				}
				mask |= uint32(n)
			}
			used |= mask
			marks = false
		default:
			if strings.Contains(arg, markField) || arg == "bpf" || arg == "--zone" {
				return math.MaxUint32
			}
		}
	}
	if marks {
		return math.MaxUint32
	}
	return used
}

func transferMask(args []string) uint32 {
	var ct, nf bool
	var used uint32
	for i, name := range args {
		if name != "--ctmask" && name != "--nfmask" {
			continue
		}
		if i+1 == len(args) {
			return math.MaxUint32
		}
		mask, err := strconv.ParseUint(args[i+1], 0, 32)
		if err != nil {
			return math.MaxUint32
		}
		used |= uint32(mask)
		if name == "--ctmask" {
			ct = true
		} else {
			nf = true
		}
	}
	if !ct || !nf {
		return math.MaxUint32
	}
	return used
}

func (p *ipSourceObjects) readNFT(raw string, now *sourceInspection) {
	if now.used == nil {
		now.used = newInventory(p.cfg.Reserved)
	}
	var own, guard strings.Builder
	readingGuard := false
	inside := false
	var table, chain string
	for line := range strings.Lines(raw) {
		if strings.HasPrefix(line, "table ") {
			table, inside = p.tableHeader(line, now.used)
			readingGuard = strings.HasPrefix(line, "table inet "+guardName+" {")
			chain = ""
		}
		if readingGuard {
			guard.WriteString(line)
			readingGuard = !strings.HasPrefix(line, "}")
		}
		if inside {
			own.WriteString(line)
			if strings.HasPrefix(line, "}") {
				inside = false
			}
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
		now.used.firewall(p.cfg, line, fmt.Sprintf("nft table %s chain %s handle %d", table, chain, handle), false)
	}
	if p.cfg.Table != 0 && now.conflict == nil {
		now.conflict = errors.Join(now.used.markError(p.cfg.MarkBit), now.used.targetConflict(p.cfg))
	}
	now.objects[returnNFT] = own.String()
	now.guard = guard.String()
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

func (p *ipSourceObjects) tableHeader(line string, u *inventory) (string, bool) {
	f := strings.Fields(line)
	const tableHeaderFields = 4
	if len(f) < tableHeaderFields {
		return "?", false
	}
	name := ruleName(f[2])
	if f[1] != "inet" {
		return name, false
	}
	if p.cfg.Table != 0 && name == p.name() {
		return name, true
	}
	if id, ok := strings.CutPrefix(name, "sourcereturn_"); ok {
		if n, err := strconv.ParseUint(id, 10, 32); err == nil {
			u.tables[uint32(n)] = "nft table " + name
		}
	}
	return name, false
}
