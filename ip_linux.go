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

	"github.com/djylb/sourcereturn/netown"
)

// Snapshot each private identity in both families, including own rows that
// somebody altered. Such a snapshot cannot match the recorded owner. The
// rows of others under the same numbers are a conflict of their own.
func (p *ipSourceObjects) inspect(ctx context.Context) (sourceInspection, error) {
	now := sourceInspection{used: newInventory(p.cfg.Reserved)}
	now.used.selectLAN(p.cfg.lanOnly())
	for _, v6 := range []bool{false, true} {
		fam := netown.FamilyArg(v6)
		for i, list := range []netown.Listing{returnRoute: netown.Routes, returnRule: netown.Rules} {
			rows, err := netown.Records(ctx, v6, list)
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

func (p *ipSourceObjects) record(now *sourceInspection, fam string, i int, row netown.RoutingRecord) error {
	if len(row) == 0 {
		return fmt.Errorf("%w: empty routing record", ErrInvalid)
	}
	// A route without a table belongs to main. Rules such as goto may omit
	// table, but every rule in the detailed listing has a priority.
	tb, err := row.Table()
	if err != nil {
		return fmt.Errorf("%w: unreadable routing table", ErrInvalid)
	}
	var prio uint32
	if i == returnRule {
		prio, err = row.Number(netown.PriorityField)
		if err != nil {
			return fmt.Errorf("%w: unreadable routing priority", ErrInvalid)
		}
	}
	family := 0
	if fam == "-6" {
		family = 1
	}
	if p.cfg.Table != 0 && (tb == p.cfg.Table || i == returnRule && prio == p.cfg.Priority) && p.carries(i, row) {
		b, e := json.Marshal(row)
		if e != nil {
			return e
		}
		index := i + family*returnRoute6
		if i == returnRule && slices.Contains(p.interfaces(returnLAN+family), row.Field("iif")) {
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
		now.used.UseRoute(fam, tb)
		if row.Field("type") == "" || row.Named("type", "unicast", "1") {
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
	raw, err := netown.ListRules(ctx)
	if err != nil {
		return err
	}
	p.readNFT(raw, now)
	return nil
}

// A multi-interface or dual-stack install can commit only a prefix.
// Track acknowledgements on this writer alone.
func (p *ipSourceObjects) add(ctx context.Context, i int, partial string, wrote *bool) error {
	writer := *p
	writer.wrote = wrote
	p = &writer
	if i == returnNFT {
		if p.cfg.Firewall != "" {
			return p.xtAction(ctx, xtAdd, nil)
		}
		var batch strings.Builder
		batch.WriteString(p.nftScript())
		return p.applyTable(ctx, &batch)
	}
	return p.changeRouting(ctx, i, true, partial)
}

func (p *ipSourceObjects) remove(ctx context.Context, i int, snapshot string) error {
	if i == returnNFT {
		if p.cfg.Firewall != "" {
			return p.xtAction(ctx, xtDelete, nil)
		}
		head, _, _ := strings.Cut(snapshot, "\n")
		v, err := netown.NFTHandle(head)
		if err != nil {
			return err
		}
		_, err = netown.Command(ctx, "", "nft", "delete", "table", "inet", "handle", strconv.FormatUint(v, 10))
		return err
	}
	return p.changeRouting(ctx, i, false, snapshot)
}
