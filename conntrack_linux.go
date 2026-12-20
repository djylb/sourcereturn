//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Select by the original dedicated endpoint and owned mark, then clear
// just our bit, qualified by the observed connection ID and its full tuple.
func (h *linuxSourceHost) clearMarks(ctx context.Context, target netip.AddrPort, verified bool) error {
	family := ipv4Name
	if target.Addr().Is6() {
		family = ipv6Name
	}
	args := []string{"-f", family, "-p", tcpProtocol, "--orig-dst", target.Addr().String(), "--dport", strconv.Itoa(int(target.Port()))}
	list := append([]string{"-L", "-o", "id", "--zone", "0", markOption, markArg(h.state.Config)}, args...)
	out, err := returnCommand(ctx, "", "conntrack", list...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "" {
		return nil
	}
	if !verified {
		return fmt.Errorf("%w: ownership changed; retaining tracked marks and pending cleanup", ErrConflict)
	}
	for line := range strings.Lines(out) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields, selectErr := conntrackSelector(line, target)
		if selectErr != nil {
			return selectErr
		}
		selector := append(slices.Clone(args), fields...)
		update := append([]string{"-U", markOption, fmt.Sprintf("0/%#x", h.state.Config.MarkBit)}, selector...)
		if _, err = returnCommand(ctx, "", "conntrack", update...); err != nil {
			// Expiry between the list and update also completes the cleanup.
			left, e := returnCommand(ctx, "", "conntrack", append([]string{"-L", markOption, markArg(h.state.Config)}, selector...)...)
			if e != nil || strings.TrimSpace(left) != "" {
				return errors.Join(err, e)
			}
		}
	}
	out, err = returnCommand(ctx, "", "conntrack", list...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "" {
		return fmt.Errorf("%w: tracked marks remain after cleanup", ErrConflict)
	}
	return nil
}

func conntrackSelector(line string, target netip.AddrPort) ([]string, error) {
	var id, src, sport string
	for field := range strings.FieldsSeq(line) {
		k, v, _ := strings.Cut(field, "=")
		switch {
		case k == "id":
			id = v
		case k == "src" && src == "":
			src = v
		case k == "sport" && sport == "":
			sport = v
		}
	}
	if _, e := strconv.ParseUint(id, 10, 32); e != nil {
		return nil, fmt.Errorf("%w: conntrack omitted valid ID", ErrInvalid)
	}
	if ip, e := netip.ParseAddr(src); e != nil || ip.BitLen() != target.Addr().BitLen() {
		return nil, fmt.Errorf("%w: conntrack omitted original source", ErrInvalid)
	}
	if _, e := strconv.ParseUint(sport, 10, 16); e != nil {
		return nil, fmt.Errorf("%w: conntrack omitted original TCP source port", ErrInvalid)
	}

	// conntrack declares --id with an optional argument. Keep the value in
	// the same argv element so the utility applies the observed ID.
	return []string{"--id=" + id, "--orig-src", src, "--sport", sport}, nil
}

// A marked flow is expected only after admission, in the default zone,
// with TCP and the original destination of a dedicated listener.
func (u *inventory) tracked(ctx context.Context, c Config, active bool) error {
	for _, family := range []string{ipv4Name, ipv6Name} {
		args := []string{"-L", "-f", family}
		if active {
			args = append(args, markOption, markArg(c))
		}
		out, err := returnCommand(ctx, "", "conntrack", args...)
		if err != nil {
			return err
		}
		for line := range strings.Lines(out) {
			if strings.TrimSpace(line) == "" || active && c.ownsFlow(line) {
				continue
			}
			mark, ok := flowMark(line)
			if !ok {
				return conflict(ErrMarkInUse, "unreadable conntrack mark ("+family+")")
			}
			if mark != 0 {
				u.useMask(mark, fmt.Sprintf("conntrack %s mark %#x", family, mark))
			}
		}
	}
	return nil
}

func flowMark(line string) (uint32, bool) {
	for field := range strings.FieldsSeq(line) {
		if raw, ok := strings.CutPrefix(field, "mark="); ok {
			value, err := strconv.ParseUint(raw, 0, 32)
			return uint32(value), err == nil
		}
	}
	return 0, false
}

func (c Config) ownsFlow(line string) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 || fields[0] != tcpProtocol {
		return false
	}
	var dst, port string
	for _, f := range fields {
		key, value, _ := strings.Cut(f, "=")
		switch {
		case key == "dst" && dst == "":
			dst = value
		case key == "dport" && port == "":
			port = value
		case (key == "zone" || key == "zone-orig" || key == "zone-reply") && value != "0":
			return false
		}
	}
	addr, err := netip.ParseAddr(dst)
	if err != nil {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && slices.Contains(c.DedicatedTCP, netip.AddrPortFrom(addr, uint16(n)))
}
