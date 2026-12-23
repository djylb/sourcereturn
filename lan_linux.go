//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
	guardLate lanStep = iota
	guardReverse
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
	for step := guardLate; step <= protectSource; step++ {
		begin(step)
		p.endpoints(func(e lanEndpoint) {
			if step == guardLate && e.protocol != udpProtocol {
				return
			}
			emit(step, e)
		})
	}
}

func (step lanStep) incoming() bool {
	return step == guardLate || step == protectInput || step == restoreInput
}

func (p *ipSourceObjects) lanRules(chain func(string, string), rule func(string)) {
	tag := fmt.Sprintf("%#x", p.cfg.lanMark())
	socket := "socket transparent 1 socket mark " + tag
	hooks := [...]struct{ name, hook string }{
		guardLate:     {"late", "type filter hook prerouting priority -199"},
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
		if step == restoreInput {
			for _, f := range p.cfg.Forwarded {
				for _, icmp := range []string{"icmp type { 3, 11, 12 }", "icmpv6 type { 1, 2, 3, 4 }"} {
					rule(fmt.Sprintf("iifname %q %s %s meta mark set %s", f.Interface, icmp, socket, tag))
				}
			}
		}
	}, func(step lanStep, e lanEndpoint) {
		family := nftFamily(e.target)
		match := e.match(step.incoming())
		if step.incoming() && e.protocol == udpProtocol {
			match += e.key("d") + " @" + e.set + " "
		}
		switch step {
		case guardLate:
			rule(match + socket + " return")
			rule(match + "drop")
		case guardReverse:
			rule(match + e.key("s") + " @" + e.set + " drop")
		case protectInput, protectOutput:
			// A transparent redirect between the early guard and the NAT
			// dispatcher can replace the socket pointer. The guard already
			// authenticated incoming datagrams against this exact set key.
			if step != protectInput || e.protocol != udpProtocol {
				match += socket + " "
			}
			rule(match + "dnat " + family + " to " + family + " daddr")
		case restoreInput:
			if e.protocol == udpProtocol {
				// The early guard already verified the socket. A later interceptor
				// may have assigned a different listener to this datagram.
				rule(match + "tproxy " + family + " to " + family + " daddr meta mark set " + tag)
			} else {
				rule(match + socket + " meta mark set " + tag)
				// FIN_WAIT2 and TIME_WAIT have no readable socket mark.
				rule(match + e.key("d") + " @" + e.set + " socket transparent 1 meta mark set " + tag)
			}
		case restoreOutput:
			rule(fmt.Sprintf("%s daddr %s %s dport %d %s meta mark set %s", family, e.target.Addr(), e.protocol, e.target.Port(), socket, tag))
		case protectSource:
			rule(match + "meta mark " + tag + " snat " + family + " to " + family + " saddr")
		}
	})
}

// Serialize the snapshot and its commit with member updates. Otherwise
// a replacement could silently discard a just-admitted key.
func (p *ipSourceObjects) applyTable(ctx context.Context, batch *strings.Builder) error {
	if p.members != nil && len(p.cfg.Forwarded) > 0 {
		p.members.mu.Lock()
		defer p.members.mu.Unlock()
		if err := p.writeElements(ctx, p.members.keys, batch); err != nil {
			return err
		}
	}
	_, err := netown.Command(ctx, batch.String(), "nft", "-f", "-")
	return err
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

func (h *linuxSourceHost) remember(ctx context.Context, conn net.Conn, proto string, target netip.AddrPort) (retireFlow, error) {
	visitor, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return nil, err
	}
	key := lanKey{endpoint{proto, target}, visitor}
	m := &h.members
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	lease := new(flowLease)
	if err = m.plan.elements(ctx, flowKeys{key: lease}); err != nil {
		return nil, err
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
