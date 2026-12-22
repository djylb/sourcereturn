//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	lateWindow = 2 * time.Minute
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
			yield(lanEndpoint{endpoint{g.protocol, ap}, g.device, fmt.Sprintf("sr%s_%d", p.token[:12], i)})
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

// Keep the live keys across table repairs. On close the kernel expires
// the exact guard independently of the connection tracking lifetime.
type lanKey struct {
	endpoint
	visitor netip.AddrPort
}

func (p *ipSourceObjects) elements(ctx context.Context, keys map[lanKey]time.Time) error {
	var batch strings.Builder
	if err := p.writeElements(ctx, keys, &batch); err != nil || batch.Len() == 0 {
		return err
	}
	_, err := returnCommand(ctx, batch.String(), "nft", "-f", "-")
	return err
}
func (p *ipSourceObjects) writeElements(ctx context.Context, keys map[lanKey]time.Time, batch *strings.Builder) error {
	var xtErr error
	now := time.Now()
	p.endpoints(func(e lanEndpoint) {
		for k, end := range keys {
			if k.endpoint != e.endpoint {
				continue
			}
			ttl := ""
			if !end.IsZero() {
				if !end.After(now) {
					continue
				}
				ttl = fmt.Sprintf(" timeout %dms", end.Sub(now).Milliseconds()+1)
			}
			if p.cfg.Firewall != "" {
				if xtErr == nil {
					xtErr = e.setCommand(ctx, setAdd, k.visitor, end)
				}
				continue
			}
			args := fmt.Sprintf("inet %s %s { %s . %d", p.name(), e.set, k.visitor.Addr(), k.visitor.Port())
			batch.WriteString("add element " + args + " }\ndelete element " + args + " }\nadd element " + args + ttl + " }\n")
		}
	})
	return xtErr
}

func (h *linuxSourceHost) remember(ctx context.Context, conn net.Conn, proto string, target netip.AddrPort) (func() error, error) {
	visitor, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return nil, err
	}
	key := lanKey{endpoint{proto, target}, visitor}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err = h.plan().elements(ctx, map[lanKey]time.Time{key: {}}); err != nil {
		return nil, err
	}
	h.keys[key] = time.Time{}
	return func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		// Serialize socket release with rule writers and re-admission. A
		// concurrent fork can retain a close-on-exec binding until exec.
		closeErr := conn.Close()
		if h.release == nil {
			return closeErr
		}
		end := time.Now().Add(lateWindow)
		h.keys[key] = end
		return errors.Join(closeErr, h.plan().elements(context.WithoutCancel(ctx), map[lanKey]time.Time{key: end}))
	}, nil
}
