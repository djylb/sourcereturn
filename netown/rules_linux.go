//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	xorMarkOption = "--xor-mark"
	orMarkOption  = "--or-mark"
	markOption    = "--mark"
	markField     = "mark"
	setWord       = "set"
	tableWord     = "table"
	chainWord     = "chain"
)

// WithoutComments removes metadata from a rule. Comments are not mark
// expressions or destination translations.
// Keep every real token (including tokens after an iptables comment) and
// remove only a complete quoted or single-word comment value. Incomplete output stays
// unchanged so the existing conservative checks still reject it.
func WithoutComments(line string, legacy bool) string {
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

// NFTMarkMask returns the mark bits that a rule may read or change. It
// recognizes explicit reads and set/clear operations with disjoint masks.
// Other operations, including a whole-mark copy, cannot be proven safe.
func NFTMarkMask(line string) uint32 {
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
		if i+4 < len(fields) && fields[i+1] == setWord && (fields[i+2] == "ct" || fields[i+2] == "meta") && fields[i+3] == markField {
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
	write := i > 1 && fields[i-2] == setWord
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

// LegacyMarkMask is [NFTMarkMask] for a line of iptables-save. xtables
// uses --mark for matches and --set-xmark for masked writes.
// CONNMARK transfers need both masks: either side defaults to all bits.
func LegacyMarkMask(line string) uint32 {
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
		case markOption, "--set-mark", "--set-xmark", "--tproxy-mark", "--and-mark", orMarkOption, xorMarkOption:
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
			case orMarkOption, xorMarkOption:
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

// ruleName replaces a name with unusual characters by a question mark.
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

// NFTHandles checks that every object and rule in a snapshot of a table
// has a handle. Rules may start with the expressions listed here.
func NFTHandles(snapshot string) bool {
	for line := range strings.Lines(snapshot) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case tableWord, chainWord, setWord, "ct", "ip", "ip6", "iifname", "oifname", "meta", "icmp", "icmpv6":
			if _, err := NFTHandle(line); err != nil {
				return false
			}
		}
	}
	return true
}

// NFTHandle returns the handle that a line of nft -a list ends with.
func NFTHandle(line string) (uint64, error) {
	_, value, _ := strings.Cut(line, "# handle ")
	handle, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if err != nil || handle == 0 {
		return 0, fmt.Errorf("%w: invalid nft object handle", ErrConflict)
	}
	return handle, nil
}

// NormalizeNFT gives the text of a table one spelling, independent of the
// release and options of nft, and drops the handles.
func NormalizeNFT(s string) string {
	s = strings.ReplaceAll(s, "mark 0x80000000/1 ", "mark & 0x80000000 == 0x80000000 ")
	var out strings.Builder
	for line := range strings.Lines(s) {
		line, _, _ = strings.Cut(line, "# handle ")
		previous := ""
		for token := range strings.FieldsSeq(line) {
			switch {
			case previous == "status" && token == "dnat":
				token = "32"
			case token == "==":
				// Equality is implicit in nft's compact rule syntax.
				continue
			case previous == "nfproto" && token == "ipv4", previous == "type" && token == "local":
				token = "2"
			case previous == "nfproto" && token == "ipv6":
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

// FlushedTable reports whether current is a table after a flush, which
// removes the rules but retains the table, owner comment, sets, chains
// and handles. A single extra rule or changed handle is foreign.
func FlushedTable(old, current string) bool {
	if old == "" || current == "" || old == current {
		return false
	}
	var skeleton strings.Builder
	for line := range strings.Lines(old) {
		if strings.Contains(line, "# handle ") {
			switch strings.Fields(line)[0] {
			case tableWord, chainWord, setWord:
			default:
				continue
			}
		}
		skeleton.WriteString(line)
	}
	return skeleton.String() == current
}

// RuleLine is one line of a rule set listing with its position.
type RuleLine struct {
	// Family is an nftables family, or the name of the tool that listed a
	// legacy table.
	Family, Table, Chain string
	// Text is the line itself. For a legacy table it is in lower case.
	Text   string
	Handle uint64
	// Saved marks a line in the syntax of iptables-save.
	Saved bool
}

// String names the position. It quotes no rule content.
func (l RuleLine) String() string {
	if l.Handle != 0 {
		return fmt.Sprintf("nft table %s chain %s handle %d", l.Table, l.Chain, l.Handle)
	}
	return fmt.Sprintf("%s table %s chain %s", l.Family, l.Table, l.Chain)
}

// ListRules returns the nftables rule set. It omits dynamic counters and
// set elements and includes kernel handles, so that an object deleted and
// created again with identical text is still distinguishable.
func ListRules(ctx context.Context) (string, error) {
	return Command(ctx, "", "nft", "-a", "-s", "-t", "-n", "list", "ruleset")
}

// VisitRules calls visit for each line of an nftables listing.
func VisitRules(raw string, visit func(RuleLine)) {
	var at RuleLine
	for line := range strings.Lines(raw) {
		if header, ok := strings.CutPrefix(line, "table "); ok {
			at = RuleLine{Table: "?"}
			family, rest, _ := strings.Cut(header, " ")
			if name, _, found := strings.Cut(rest, " "); found {
				at.Family, at.Table = family, ruleName(name)
			}
		}
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "chain "); ok {
			word, _, _ := strings.Cut(name, " ")
			at.Chain = ruleName(word)
		}
		at.Handle = 0
		if _, number, ok := strings.Cut(line, "# handle "); ok {
			// Unparsable content only leaves the position less precise.
			at.Handle, _ = strconv.ParseUint(strings.TrimSpace(number), 10, 64)
		}
		at.Text = line
		visit(at)
	}
}

// VisitAllRules calls visit for each line of nftables and of the loaded
// legacy tables. A host that has rules but no tool to read them is an error.
func VisitAllRules(ctx context.Context, visit func(RuleLine)) error {
	raw, err := ListRules(ctx)
	if err == nil {
		VisitRules(raw, visit)
	} else if errors.Is(err, ErrToolMissing) {
		err = visitWithoutTool(ctx, visit, err)
	}
	if err != nil {
		return err
	}
	return VisitLegacyRules(ctx, visit)
}

// visitWithoutTool reads nftables through the compatible iptables, on a
// host that has only this one. That tool lists the tables of iptables and
// leaves out all others without an error, so that the kernel is asked for
// the tables first.
func visitWithoutTool(ctx context.Context, visit func(RuleLine), missing error) error {
	tables, err := nftablesTables(ctx)
	if err != nil {
		return errors.Join(missing, err)
	}
	for _, p := range []struct {
		tool   string
		family byte
	}{{"iptables-nft-save", unix.NFPROTO_IPV4}, {"ip6tables-nft-save", unix.NFPROTO_IPV6}} {
		names := tables[p.family]
		delete(tables, p.family)
		if len(names) == 0 {
			continue
		}
		if slices.ContainsFunc(names, func(name string) bool { return !iptablesTable(name) }) {
			return missing
		}
		raw, err := Command(ctx, "", p.tool)
		if errors.Is(err, ErrToolMissing) || err == nil && savedInPart(raw) {
			return missing
		}
		if err != nil {
			return err
		}
		VisitSavedRules(raw, p.tool, visit)
	}
	if len(tables) != 0 {
		return missing
	}
	return nil
}

// iptablesTable reports whether iptables-save knows the table.
func iptablesTable(name string) bool {
	switch name {
	case "raw", "mangle", "nat", "filter", "security":
		return true
	}
	return false
}

// savedInPart reports that iptables-save met something of nftables that it
// cannot express. It says so in a comment of its output only.
func savedInPart(raw string) bool {
	for line := range strings.Lines(raw) {
		if strings.HasPrefix(line, "# Table ") && strings.Contains(line, "incompatible") {
			return true
		}
	}
	return false
}

// nftablesTables lists the names of all nftables tables by family. A kernel
// without nftables has none.
func nftablesTables(ctx context.Context) (map[byte][]string, error) {
	const (
		headerLen     = 4 // struct nfgenmsg
		attributeName = 1 // NFTA_TABLE_NAME
	)
	tables := make(map[byte][]string)
	rows, err := Exchange(ctx, unix.NETLINK_NETFILTER, netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETTABLE, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, headerLen),
	})
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPROTONOSUPPORT) {
		return tables, nil
	}
	if err != nil {
		return nil, Diagnostic("nftables tables", err)
	}
	for _, row := range rows {
		if len(row.Data) < headerLen {
			return nil, unix.EPROTO
		}
		d, err := netlink.NewAttributeDecoder(row.Data[headerLen:])
		if err != nil {
			return nil, err
		}
		name := ""
		for d.Next() {
			if d.Type() == attributeName {
				name = d.String()
			}
		}
		if err = d.Err(); err != nil {
			return nil, err
		}
		tables[row.Data[0]] = append(tables[row.Data[0]], name)
	}
	return tables, nil
}

// VisitLegacyRules calls visit for each line of the loaded legacy tables,
// which nft does not list. A host without a matching tool is an error.
func VisitLegacyRules(ctx context.Context, visit func(RuleLine)) error {
	for _, p := range []struct{ file, tool, plain string }{
		{"/proc/net/ip_tables_names", "iptables-legacy-save", "iptables-save"},
		{"/proc/net/ip6_tables_names", "ip6tables-legacy-save", "ip6tables-save"},
	} {
		b, err := os.ReadFile(p.file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(b))) == 0 {
			continue
		}
		out, err := Command(ctx, "", p.tool)
		if errors.Is(err, ErrToolMissing) && legacyTool(ctx, p.plain) {
			out, err = Command(ctx, "", p.plain)
		}
		if err != nil {
			return err
		}
		VisitSavedRules(out, p.tool, visit)
	}
	return nil
}

// legacyTool reports whether the tool without a variant in its name reads
// the legacy tables, as on hosts that have only this one.
func legacyTool(ctx context.Context, name string) bool {
	version, err := Command(ctx, "", name, "--version")
	return err == nil && !strings.Contains(version, "nf_tables")
}

// VisitSavedRules calls visit for each line that iptables-save printed.
func VisitSavedRules(raw, tool string, visit func(RuleLine)) {
	at := RuleLine{Family: tool, Table: "?", Saved: true}
	for line := range strings.Lines(strings.ToLower(raw)) {
		if v, ok := strings.CutPrefix(line, "*"); ok {
			at.Table = ruleName(strings.TrimSpace(v))
		}
		at.Chain = "?"
		if v, ok := strings.CutPrefix(line, "-a "); ok {
			word, _, _ := strings.Cut(v, " ")
			at.Chain = ruleName(word)
		}
		at.Text = line
		visit(at)
	}
}
