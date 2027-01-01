//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/djylb/sourcereturn/netown"

	"golang.org/x/sys/unix"
)

// A set belongs to one protocol, device and backend endpoint. Together
// with the visitor address and port this identifies exactly one flow.
type lanEndpoint struct {
	endpoint
	device, set string
}

func (p *ipSourceObjects) endpoints(yield func(lanEndpoint)) {
	i := 0
	for _, g := range p.cfg.groups() {
		if !g.lan {
			continue
		}
		for _, ap := range g.targets {
			index, ok := p.indices[g.protocol+ap.String()]
			if !ok {
				index = i
			}
			yield(lanEndpoint{endpoint{g.protocol, ap}, g.device, fmt.Sprintf("sr%s_%d", p.token[:12], index)})
			i++
		}
	}
}

func (e lanEndpoint) key(dir string) string {
	return fmt.Sprintf("%s %saddr . %s %sport", nftFamily(e.target), dir, e.protocol, dir)
}

func (e lanEndpoint) match(in bool) string {
	dir, dev := "d", outputName
	if in {
		dir, dev = "s", inputName
	}
	return fmt.Sprintf("%s %q %s %saddr %s %s %sport %d ", dev, e.device, nftFamily(e.target), dir, e.target.Addr(), e.protocol, dir, e.target.Port())
}

// These are logical operations. A writer may combine operations at a
// single hook when its terminal verdict already protects the packet.
type lanStep int

const (
	guardReverse lanStep = iota
	protectInput
	protectOutput
	restoreInput
	restoreOutput
	protectSource
)

func (p *ipSourceObjects) lanPlan(begin func(step lanStep), emit func(step lanStep, e lanEndpoint)) {
	if len(p.cfg.Forwarded) == 0 {
		return
	}
	for step := guardReverse; step <= protectSource; step++ {
		begin(step)
		p.endpoints(func(e lanEndpoint) { emit(step, e) })
	}
}

func (step lanStep) incoming() bool { return step == protectInput || step == restoreInput }

// The set holds a flow from before its first packet until its late packets
// have passed. Every rule recognizes the packets of a flow by its complete
// tuple alone. It needs neither a connection record, which an idle flow
// loses, nor a lookup of the socket, which many gateways have no module for
// and which finds no mark after close.
func (p *ipSourceObjects) lanRules(chain func(string, string), rule func(string)) {
	tag := fmt.Sprintf("%#x", p.cfg.lanMark())
	hooks := [...]struct{ name, hook string }{
		guardReverse:  {"reverse", "type filter hook forward priority -199"},
		protectInput:  {"incoming", fmt.Sprintf("type nat hook prerouting priority %d", destinationPriority)},
		protectOutput: {"outgoing", fmt.Sprintf("type nat hook output priority %d", destinationPriority)},
		restoreInput:  {"receive", "type filter hook prerouting priority 300"},
		restoreOutput: {"send", "type route hook output priority 300"},
		protectSource: {"source", fmt.Sprintf("type nat hook postrouting priority %d", sourcePriority)},
	}
	p.lanPlan(func(step lanStep) {
		hook := hooks[step]
		chain(hook.name, hook.hook+"; policy accept;")
		if step.incoming() || step == guardReverse {
			rule("ct status dnat return")
		}
	}, func(step lanStep, e lanEndpoint) {
		family := nftFamily(e.target)
		match := e.match(step.incoming())
		if step.incoming() {
			match += e.key("d")
		} else {
			match += e.key("s")
		}
		match += " @" + e.set + " "
		switch step {
		case guardReverse:
			rule(match + "drop")
		case protectInput, protectOutput:
			rule(match + "dnat " + family + " to " + family + " daddr")
		case restoreInput:
			e.errorRules(func(line string) { rule(line + "meta mark set " + tag) })
			if e.protocol == udpProtocol && !p.direct {
				// A transparent proxy may have assigned its listener to the
				// datagram. Only another assignment returns it. Without a
				// socket of this flow the datagram is late.
				rule(match + "tproxy " + family + " to " + family + " daddr meta mark set " + tag + " accept")
				rule(match + "drop")
			} else {
				rule(match + "meta mark set " + tag)
			}
		case restoreOutput:
			// An earlier mark may already have changed the interface.
			_, match, _ = strings.Cut(match, fmt.Sprintf("%q ", e.device))
			rule(match + "meta mark set " + tag)
		case protectSource:
			rule(match + "snat " + family + " to " + family + " saddr")
		}
	})
}

// An ICMP error quotes a packet of the flow, and its connection record is
// that of the flow. The device may have sent the first packet of it.
func (e lanEndpoint) errorRules(rule func(string)) {
	family, icmp := nftFamily(e.target), "icmp type { 3, 11, 12 }"
	if e.target.Addr().Is6() {
		icmp = "icmpv6 type { 1, 2, 3, 4 }"
	}
	protocol := unix.IPPROTO_TCP
	if e.protocol == udpProtocol {
		protocol = unix.IPPROTO_UDP
	}
	for _, dir := range []string{"original", "reply"} {
		rule(fmt.Sprintf("iifname %q %s ct protocol %d ct %s %s daddr %s ct %s proto-dst %d ct %s %s saddr . ct %s proto-src @%s ",
			e.device, icmp, protocol, dir, family, e.target.Addr(), dir, e.target.Port(), dir, family, dir, e.set))
	}
}

// Serialize the snapshot and its commit with member updates. Otherwise
// a replacement could silently discard a just-admitted key.
//
// A kernel without the transparent proxy expression refuses the complete
// batch and keeps the previous state. No other nftables rule can take a
// datagram there, and the plan works without the expression.
func (p *ipSourceObjects) applyTable(ctx context.Context, before string) error {
	var keys strings.Builder
	if p.members != nil && len(p.cfg.Forwarded) > 0 {
		p.members.mu.Lock()
		defer p.members.mu.Unlock()
		if err := p.writeElements(ctx, p.members.keys, &keys); err != nil {
			return err
		}
	}
	err := p.writeTable(ctx, before, keys.String())
	if err == nil || !p.assigns() || ctx.Err() != nil {
		return err
	}
	plain := *p
	plain.direct = true
	return plain.writeTable(ctx, before, keys.String())
}

func (p *ipSourceObjects) writeTable(ctx context.Context, before, keys string) error {
	_, err := netown.Command(ctx, before+p.nftScript()+keys, "nft", "-f", "-")
	return err
}

// assigns reports whether the plan returns datagrams from another listener.
func (p *ipSourceObjects) assigns() bool {
	return !p.direct && slices.ContainsFunc(p.cfg.Forwarded, func(f Forwarded) bool { return len(f.UDP) > 0 })
}

func (p *ipSourceObjects) writeElements(ctx context.Context, keys flowKeys, batch *strings.Builder) error {
	now := time.Now()
	p.endpoints(func(e lanEndpoint) {
		for k, lease := range keys {
			if k.endpoint != e.endpoint {
				continue
			}
			ttl := keyTTL(lease.end, now)
			if ttl <= 0 {
				continue
			}
			args := fmt.Sprintf("inet %s %s { %s . %d", p.name(), e.set, k.visitor.Addr(), k.visitor.Port())
			batch.WriteString("add element " + args + fmt.Sprintf(" timeout %dms", max(1, ttl.Milliseconds())) + " }\n")
		}
	})
	return ctx.Err()
}

type lanKey struct {
	endpoint
	visitor netip.AddrPort
}

// Each registration gets a distinct lease, even for a reused tuple.
type flowLease struct{ end time.Time }
type flowKeys map[lanKey]*flowLease

// Allocate the batch only when the first LAN socket is retired.
type flowBatch struct{ keys flowKeys }

func (b *flowBatch) add(key lanKey, lease *flowLease) {
	if b.keys == nil {
		b.keys = make(flowKeys)
	}
	b.keys[key] = lease
}

// Member writes must stay ordered with each other and with a table
// replacement. Host inspections, journaling and routing use a separate
// lock and never prevent socket closure or periodic lease renewal.
type lanMembers struct {
	mu     sync.Mutex
	keys   flowKeys
	plan   *ipSourceObjects
	closed bool
}

func (m *lanMembers) renew(ctx context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || len(m.keys) == 0 {
		return nil
	}
	for k, lease := range m.keys {
		if !lease.end.IsZero() && !now.Before(lease.end) {
			delete(m.keys, k)
		}
	}
	if err := m.plan.elements(ctx, m.keys); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return errors.Join(netown.ErrMissing, err)
		}
		return err
	}
	return nil
}

func (h *linuxSourceHost) remember(ctx context.Context, visitor netip.AddrPort, proto string, target netip.AddrPort) (retireFlow, error) {
	key := lanKey{endpoint{proto, target}, visitor}
	m := &h.members
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	lease := new(flowLease)
	if err := m.plan.elements(ctx, flowKeys{key: lease}); err != nil {
		return nil, netown.Diagnostic("register LAN flow", err)
	}
	m.keys[key] = lease
	return func(batch *flowBatch) error {
		if batch != nil {
			batch.add(key, lease)
			return nil
		}
		return m.retireBatch(context.WithoutCancel(ctx), flowKeys{key: lease})
	}, nil
}

func (m *lanMembers) retireBatch(ctx context.Context, batch flowKeys) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	now := time.Now()
	for k, lease := range batch {
		if m.keys[k] != lease {
			delete(batch, k)
			continue
		}
		window := udpWindow
		if k.protocol == tcpProtocol {
			window = tcpWindow
		}
		lease.end = now.Add(window)
	}
	return m.plan.elements(ctx, batch)
}
