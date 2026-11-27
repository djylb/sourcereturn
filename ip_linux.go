//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"strconv"
	"strings"
)

func ipRecords(ctx context.Context, family string, args ...string) ([]ipRecord, error) {
	raw, err := returnCommand(ctx, "", "ip", append([]string{"-j", "-N", family}, args...)...)
	if err != nil {
		return nil, err
	}
	var rec []ipRecord
	if err = json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("%w: expected routing record array", fs.ErrInvalid)
	}
	return rec, nil
}

// Snapshot each private identity in both families, including unexpected
// extra rules/routes. Such a snapshot cannot match the recorded owner.
func (p *ipSourceObjects) inspect(ctx context.Context) (sourceInspection, error) {
	var now sourceInspection
	for _, fam := range []string{"-4", "-6"} {
		for i, kind := range []string{routeKind, "rule"} {
			args := []string{kind, "show"}
			if i == returnRoute {
				args = append(args, "table", "all")
			} else {
				// Rule protocol is the kernel's owner tag. Some iproute2
				// versions omit it from the ordinary rule listing.
				args = []string{"-details", kind, "show"}
			}
			rows, err := ipRecords(ctx, fam, args...)
			if err != nil {
				return now, err
			}
			for _, row := range rows {
				if err = p.record(&now, fam, i, row); err != nil {
					return now, err
				}
			}
		}
	}
	err := p.inspectNFT(ctx, &now)
	return now, err
}

func (p *ipSourceObjects) record(now *sourceInspection, fam string, i int, row ipRecord) error {
	if len(row) == 0 {
		return fmt.Errorf("%w: empty routing record", fs.ErrInvalid)
	}
	// A route without a table belongs to main. Rules such as goto may omit
	// table, but every rule in the detailed listing has a priority.
	var tb, prio uint32
	var err error
	if row["table"] != nil {
		switch row.field("table") {
		case "local":
			tb = 255
		case "main":
			tb = 254
		case "default":
			tb = 253
		default:
			tb, err = row.number("table")
			if err != nil {
				return fmt.Errorf("%w: unreadable routing table", fs.ErrInvalid)
			}
		}
	}
	if i == returnRule {
		prio, err = row.number(priorityField)
		if err != nil {
			return fmt.Errorf("%w: unreadable routing priority", fs.ErrInvalid)
		}
	}
	if tb == p.cfg.Table || i == returnRule && prio == p.cfg.Priority {
		b, e := json.Marshal(row)
		if e != nil {
			return e
		}
		index := i
		if fam == "-6" {
			index += returnRoute6
		}
		now.objects[index] += fam + string(b) + "\n"
		return nil
	}
	if now.conflict == nil && i == returnRule && row["fwmark"] != nil {
		now.conflict = p.markConflict(row, prio)
	}
	return nil
}
func (p *ipSourceObjects) markConflict(row ipRecord, prio uint32) error {
	mask := uint32(math.MaxUint32)
	if row["fwmask"] != nil {
		var err error
		mask, err = row.number("fwmask")
		if err != nil {
			return fmt.Errorf("%w: unrecognized policy mark mask at priority %d", ErrConflict, prio)
		}
	}
	if mask&p.cfg.MarkBit != 0 {
		return fmt.Errorf("%w: policy rule priority %d already uses mask %#x", ErrConflict, prio, mask)
	}
	return nil
}

func (p *ipSourceObjects) inspectNFT(ctx context.Context, now *sourceInspection) error {
	// -s omits dynamic counters and -a includes kernel handles so a
	// delete/recreate with identical rule text is still distinguishable.
	raw, err := returnCommand(ctx, "", "nft", "-a", "-s", "-n", "list", "ruleset")
	if err != nil {
		return err
	}
	p.readNFT(raw, now)
	return nil
}

func (p *ipSourceObjects) add(ctx context.Context, i int) error {
	if i == returnNFT {
		_, err := returnCommand(ctx, p.nftScript(), "nft", "-f", "-")
		return err
	}
	_, err := returnCommand(ctx, "", "ip", p.ipArgs(i, "add")...)
	return err
}

func (p *ipSourceObjects) remove(ctx context.Context, i int, snapshot string) error {
	if i == returnNFT {
		head, _, _ := strings.Cut(snapshot, "\n")
		v, err := nftHandle(head)
		if err != nil {
			return err
		}
		_, err = returnCommand(ctx, "", "nft", "delete", "table", "inet", "handle", strconv.FormatUint(v, 10))
		return err
	}
	_, err := returnCommand(ctx, "", "ip", p.ipArgs(i, "del")...)
	return err
}
