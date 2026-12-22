//go:build linux && !android

package sourcereturn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Snapshot each private identity in both families, including unexpected
// extra rules/routes. Such a snapshot cannot match the recorded owner.
func (p *ipSourceObjects) inspect(ctx context.Context) (sourceInspection, error) {
	now := sourceInspection{used: newInventory(p.cfg.Reserved)}
	now.used.lanOnly = p.cfg.lanOnly()
	for _, fam := range []string{"-4", "-6"} {
		for _, i := range []int{returnRoute, returnRule} {
			rows, err := ipRecords(ctx, fam, i)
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
	for i := range now.partialLAN {
		index := i + returnLAN
		rows := now.objects[index]
		if rows != "" && !p.owns(index, rows) && p.ownsRows(index, rows, true) {
			now.partialLAN[i] = rows
			now.objects[index] = ""
		}
	}
	if err := p.inspectNFT(ctx, &now); err != nil {
		return now, err
	}
	if p.cfg.Table != 0 && now.conflict == nil {
		_, now.conflict = now.used.choose(p.cfg, Resources{})
		for i, kind := range []int{returnRoute, returnRoute6} {
			if p.cfg.wants(kind) && now.conflict == nil {
				now.conflict = now.used.localError(i)
			}
		}
	}
	return now, nil
}

func (p *ipSourceObjects) record(now *sourceInspection, fam string, i int, row ipRecord) error {
	if len(row) == 0 {
		return fmt.Errorf("%w: empty routing record", ErrInvalid)
	}
	// A route without a table belongs to main. Rules such as goto may omit
	// table, but every rule in the detailed listing has a priority.
	var tb, prio uint32
	var err error
	if row["table"] != nil {
		switch row.field("table") {
		case localName:
			tb = 255
		case "main":
			tb = 254
		case "default":
			tb = 253
		default:
			tb, err = row.number("table")
			if err != nil {
				return fmt.Errorf("%w: unreadable routing table", ErrInvalid)
			}
		}
	}
	if i == returnRule {
		prio, err = row.number(priorityField)
		if err != nil {
			return fmt.Errorf("%w: unreadable routing priority", ErrInvalid)
		}
	}
	family := 0
	if fam == "-6" {
		family = 1
	}
	if p.cfg.Table != 0 && (tb == p.cfg.Table || i == returnRule && prio == p.cfg.Priority) {
		b, e := json.Marshal(row)
		if e != nil {
			return e
		}
		index := i + family*returnRoute6
		if i == returnRule && slices.Contains(p.interfaces(returnLAN+family), row.field("iif")) {
			index = returnLAN + family
		}
		now.objects[index] += fam + string(b) + "\n"
		return nil
	}
	if i == returnRule {
		if e := now.used.rule(row, fam, prio, tb, p.cfg.wants(family*returnRoute6)); e != nil {
			now.conflict = e
		}
	} else {
		if tb != 0 {
			now.used.tables[tb] = fmt.Sprintf("%s route in table %d", fam, tb)
		}
		if row.field("type") == "" || row.named("type", "unicast", "1") {
			now.used.unicast[family] = true
		}
	}
	return nil
}

func (p *ipSourceObjects) inspectNFT(ctx context.Context, now *sourceInspection) error {
	if p.cfg.Firewall != "" {
		err := p.xtAction(ctx, "", now)
		if errors.Is(err, ErrOwnerConflict) {
			now.partial = true
			now.conflict = err
			return nil
		}
		return err
	}
	// -s omits dynamic counters and -a includes kernel handles so a
	// delete/recreate with identical rule text is still distinguishable.
	raw, err := returnCommand(ctx, "", "nft", "-a", "-s", "-t", "-n", "list", "ruleset")
	if err != nil {
		return err
	}
	p.readNFT(raw, now)
	return nil
}

func (p *ipSourceObjects) add(ctx context.Context, i int) error {
	if i == returnNFT {
		if p.cfg.Firewall != "" {
			return p.xtAction(ctx, xtAdd, nil)
		}
		var batch strings.Builder
		batch.WriteString(p.nftScript())
		if err := p.writeElements(ctx, p.keys, &batch); err != nil {
			return err
		}
		_, err := returnCommand(ctx, batch.String(), "nft", "-f", "-")
		return err
	}
	return p.changeRouting(ctx, i, true, "")
}

func (p *ipSourceObjects) remove(ctx context.Context, i int, snapshot string) error {
	if i == returnNFT {
		if p.cfg.Firewall != "" {
			return p.xtAction(ctx, xtDelete, nil)
		}
		head, _, _ := strings.Cut(snapshot, "\n")
		v, err := nftHandle(head)
		if err != nil {
			return err
		}
		_, err = returnCommand(ctx, "", "nft", "delete", "table", "inet", "handle", strconv.FormatUint(v, 10))
		return err
	}
	return p.changeRouting(ctx, i, false, snapshot)
}
