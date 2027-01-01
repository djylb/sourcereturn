//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"github.com/djylb/sourcereturn/netown"
)

// Set names persist across updates, so their positions cannot depend on
// which interface received an additional endpoint most recently.
type previousPlan struct {
	TCP       []netip.AddrPort
	LAN       []Forwarded
	Positions map[string]int
}

func (p *ipSourceObjects) positions() map[string]int {
	result := maps.Clone(p.indices)
	if result == nil {
		result = make(map[string]int)
	}
	p.endpoints(func(e lanEndpoint) {
		key := e.protocol + e.target.String()
		if _, ok := result[key]; !ok {
			result[key] = len(result)
		}
	})
	return result
}

func (p *ipSourceObjects) validPositions() bool {
	if len(p.indices) == 0 {
		return true
	}
	seen := make(map[int]bool)
	valid := true
	p.endpoints(func(e lanEndpoint) {
		i, ok := p.indices[e.protocol+e.target.String()]
		valid = valid && ok && !seen[i] && i >= 0 && i < len(p.indices)
		seen[i] = true
	})
	return valid && len(seen) == len(p.indices)
}

func extendList(old, requested []netip.AddrPort) []netip.AddrPort {
	result := slices.Clone(old)
	for _, ap := range requested {
		if !slices.Contains(result, ap) {
			result = append(result, ap)
		}
	}
	return result
}

func (c Config) expanded(t Targets) Config {
	c.DedicatedTCP = extendList(c.DedicatedTCP, t.DedicatedTCP)
	c.Forwarded = cloneLAN(c.Forwarded)
	for _, f := range t.Forwarded {
		i := slices.IndexFunc(c.Forwarded, func(g Forwarded) bool { return f.Interface == g.Interface })
		if i < 0 {
			c.Forwarded = append(c.Forwarded, f)
			continue
		}
		g := &c.Forwarded[i]
		g.TCP = extendList(g.TCP, f.TCP)
		g.UDP = extendList(g.UDP, f.UDP)
	}
	return c
}

func (h *linuxSourceHost) grow(ctx context.Context, t Targets) error {
	j := h.state
	old := h.plan()
	next := j.Config.expanded(t)
	if err := next.validateResources(); err != nil {
		return err
	}
	// Switching between local-only and LAN-only routing requires a
	// different mark allocation and a different local policy rule.
	if len(j.Config.Forwarded) == 0 && len(next.Forwarded) > 0 || !next.lanOnly() && len(next.Forwarded) > 0 && next.LANMark == 0 {
		return ErrDenied
	}
	current, err := old.inspect(ctx)
	if err != nil {
		return err
	}
	if current.conflict != nil {
		return current.conflict
	}
	if current.partial || current.objects != j.objects() {
		return netown.ErrMissing
	}
	j.Previous = &previousPlan{j.Config.DedicatedTCP, j.Config.Forwarded, j.Positions}
	j.Config = next
	temp := ipSourceObjects{cfg: next, token: j.Token, indices: old.positions()}
	j.Positions = temp.positions()
	p := j.plan(&h.members)
	if err = h.checkGrowth(ctx, p, t); err != nil {
		return err
	}
	// Persist both layouts before replacing any chains. After a crash,
	// recovery accepts either verified version of each private chain.
	j.Pending = returnNFT + 1
	if err = h.save(j); err != nil {
		return err
	}
	h.setState(j)
	if err = p.replaceFirewall(ctx, current.objects[returnNFT]); err != nil {
		return err
	}
	return h.finishGrowth(ctx)
}

func (h *linuxSourceHost) checkGrowth(ctx context.Context, p *ipSourceObjects, t Targets) error {
	// Inspect foreign rules against the enlarged target list too. The old
	// xt links still describe the currently installed private chains.
	now, err := p.inspect(ctx)
	if err != nil || now.conflict != nil {
		return errors.Join(err, now.conflict)
	}
	return h.checkConfig(ctx, p.cfg, &t, now.used)
}

func (p *ipSourceObjects) replaceFirewall(ctx context.Context, snapshot string) error {
	if p.cfg.Firewall != "" {
		return p.xtAction(ctx, xtAdd, nil)
	}
	remove, err := deleteTable(snapshot)
	if err != nil {
		return err
	}
	return p.applyTable(ctx, remove)
}

// misses reports that a transparent proxy takes datagrams since the table
// was written by a kernel without the expression that returns them.
func (h *linuxSourceHost) misses(now sourceInspection) bool {
	current := now.objects[returnNFT]
	p := h.plan()
	return !h.refused && now.used != nil && now.used.proxied != "" && now.conflict == nil && p.cfg.Firewall == "" &&
		p.assigns() && current != "" && current == h.state.Owned[returnNFT] && !p.matches(current)
}

func (h *linuxSourceHost) assign(ctx context.Context, now sourceInspection) error {
	j := h.state
	j.Pending = returnNFT + 1
	if err := h.save(j); err != nil {
		return err
	}
	h.setState(j)
	p := h.plan()
	if err := p.replaceFirewall(ctx, now.objects[returnNFT]); err != nil {
		return netown.MutationError(err)
	}
	if err := h.finishGrowth(ctx); err != nil {
		return err
	}
	if h.refused = !h.plan().matches(h.state.Owned[returnNFT]); h.refused {
		slog.Warn("a transparent proxy takes UDP answers of LAN devices, and the kernel has no nftables tproxy expression", "rule", now.used.proxied)
	}
	return nil
}

func (h *linuxSourceHost) finishGrowth(ctx context.Context) error {
	j := h.state
	p := j.plan(&h.members)
	p.previous = nil
	now, err := p.inspect(ctx)
	if err != nil || now.conflict != nil {
		return errors.Join(err, now.conflict)
	}
	if !p.owns(returnNFT, now.objects[returnNFT]) {
		return netown.ErrMissing
	}
	j.record(returnNFT, now.objects[returnNFT])
	if j.Pending == returnNFT+1 {
		j.Pending = 0
	}
	j.Active = j.Active || len(j.Config.DedicatedTCP) > 0
	if err = h.save(j); err != nil {
		return err
	}
	h.setState(j)
	if _, err = h.installObserved(ctx, now); err != nil {
		return err
	}
	j = h.state
	j.Previous = nil
	if err = h.save(j); err != nil {
		return err
	}
	h.setState(j)
	return nil
}

func (j *sourceJournal) plan(members *lanMembers) *ipSourceObjects {
	p := &ipSourceObjects{cfg: j.Config, token: j.Token, members: members, indices: j.Positions}
	if prev := j.Previous; prev != nil {
		before := j.Config
		before.Forwarded, before.DedicatedTCP = prev.LAN, prev.TCP
		p.previous = &ipSourceObjects{cfg: before, token: j.Token, indices: prev.Positions}
	}
	return p
}

// Resume only a durable expansion. An interrupted restore may have
// committed a single family or table. Each old or new chain is verified
// before the writer emits a change, including on the cleanup path.
func (h *linuxSourceHost) resumeGrowth(ctx context.Context) error {
	p := h.plan()
	now, err := p.inspect(ctx)
	if err != nil || now.conflict != nil {
		return errors.Join(err, now.conflict)
	}
	current := now.objects[returnNFT]
	if !p.owns(returnNFT, current) {
		if current != "" && current != h.state.Owned[returnNFT] {
			return conflict(ErrOwnerConflict, "changed firewall during expansion")
		}
		if err = p.replaceFirewall(ctx, current); err != nil {
			return netown.MutationError(err)
		}
	}
	return h.finishGrowth(ctx)
}
