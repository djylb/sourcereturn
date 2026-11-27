//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Select by the original dedicated endpoint and owned mark, then clear
// just our bit, qualified by the observed connection ID and its full tuple.
func (h *linuxSourceHost) clearMarks(ctx context.Context, target netip.AddrPort, verified bool) error {
	family := "ipv4"
	if target.Addr().Is6() {
		family = "ipv6"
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
		return fmt.Errorf("%w: transparent return ownership changed; retaining tracked marks and pending cleanup", ErrConflict)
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
		return fmt.Errorf("%w: tracked transparent return marks remain after cleanup", ErrConflict)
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
		return nil, fmt.Errorf("%w: conntrack omitted valid ID", fs.ErrInvalid)
	}
	if ip, e := netip.ParseAddr(src); e != nil || ip.BitLen() != target.Addr().BitLen() {
		return nil, fmt.Errorf("%w: conntrack omitted original source", fs.ErrInvalid)
	}
	if _, e := strconv.ParseUint(sport, 10, 16); e != nil {
		return nil, fmt.Errorf("%w: conntrack omitted original TCP source port", fs.ErrInvalid)
	}

	// conntrack declares --id with an optional argument. Keep the value in
	// the same argv element so the utility applies the observed ID.
	return []string{"--id=" + id, "--orig-src", src, "--sport", sport}, nil
}

// A marked flow is expected only after admission, in the default zone,
// with TCP and the original destination of a dedicated listener.
func (h *linuxSourceHost) checkMarks(ctx context.Context, active bool) error {
	for _, family := range []string{"ipv4", "ipv6"} {
		out, err := returnCommand(ctx, "", "conntrack", "-L", "-f", family, markOption, markArg(h.state.Config))
		if err != nil {
			return err
		}
		for line := range strings.Lines(out) {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !active || !h.state.Config.ownsFlow(line) {
				return fmt.Errorf("%w: conntrack mark in use outside the reservation (%s)", ErrConflict, family)
			}
		}
	}
	return nil
}

func (c Reservation) ownsFlow(line string) bool {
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
	return err == nil && slices.Contains(c.DedicatedTargets, netip.AddrPortFrom(addr, uint16(n)))
}
