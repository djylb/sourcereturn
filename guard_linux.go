//go:build linux && !android

package sourcereturn

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Guards outlive the routing plan. A port remains protected even when
// its last endpoint is revoked. Addresses do not narrow wildcard replies.
type udpPort struct {
	Port uint16
	IPv6 bool
}

type udpGuard struct {
	Token, Snapshot string
	Ports           []udpPort
}

// Next is durable before the nft batch. A fresh token distinguishes a
// committed replacement even if only the admission list changed.
type udpChange struct {
	Guard   udpGuard
	Targets []netip.AddrPort
	Live    bool
}

func newToken() string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

func udpPorts(prior []udpPort, targets []netip.AddrPort) []udpPort {
	ports := slices.Clone(prior)
	for _, a := range targets {
		ports = append(ports, udpPort{a.Port(), a.Addr().Is6()})
	}
	slices.SortFunc(ports, func(a, b udpPort) int {
		if a.IPv6 != b.IPv6 {
			if a.IPv6 {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.Port, b.Port)
	})
	return slices.Compact(ports)
}

// Match ICMP errors quoting an injected UDP datagram with the standard
// IPv4/IPv6 header and the dedicated destination port.
func (p udpPort) selectors() [2]string {
	family := ipv4Name
	quote := "icmp type { 3, 11, 12 } @th,64,8 69 @th,136,8 17 @th,240,16"
	if p.IPv6 {
		family = ipv6Name
		quote = "icmpv6 type { 1, 2, 3, 4 } @th,112,8 17 @th,400,16"
	}
	return [2]string{fmt.Sprintf("meta nfproto %s udp sport %d", family, p.Port), fmt.Sprintf("%s %d", quote, p.Port)}
}

func (g udpGuard) table() string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\ncomment %q\nchain protect {\n%s\n", guardName, g.Token, guardHook)
	for _, p := range g.Ports {
		for _, selector := range p.selectors() {
			fmt.Fprintf(&b, "oifname != \"lo\" %s fib saddr type local drop\n", selector)
		}
	}
	b.WriteString("}\n}\n")
	return b.String()
}

func (g udpGuard) owns(snapshot string) bool {
	return g.Token != "" && nftHandles(snapshot) && normalizeNFT(snapshot) == normalizeNFT(g.table())
}

func guardConflict() error { return conflict(ErrOwnerConflict, "inet "+guardName) }

func deleteTable(snapshot string) (string, error) {
	if snapshot == "" {
		return "", nil
	}
	head, _, _ := strings.Cut(snapshot, "\n")
	id, err := nftHandle(head)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("delete table inet handle %d\n", id), nil
}

func (j *sourceJournal) batch(now sourceInspection, next *udpChange) (string, error) {
	if now.guard != "" && now.guard != j.Guard.Snapshot && !flushedTable(j.Guard.Snapshot, now.guard) {
		return "", guardConflict()
	}
	script, err := deleteTable(now.guard)
	if err != nil {
		return "", err
	}
	if next.Guard.Token != "" {
		script += fmt.Sprintf("create table inet %s { comment %q; }\n", guardName, next.Guard.Token) + next.Guard.table()
	}
	if next.Live {
		current := now.objects[returnNFT]
		if current == "" || current != j.Owned[returnNFT] {
			return "", conflict(ErrOwnerConflict, "nft table")
		}
		remove, e := deleteTable(current)
		if e != nil {
			return "", e
		}
		plan := ipSourceObjects{cfg: j.Config, token: j.Token}
		plan.cfg.DedicatedUDP = next.Targets
		script += remove + plan.nftScript()
	}
	return script, nil
}

func (h *linuxSourceHost) updateNFT(ctx context.Context, now sourceInspection, next *udpChange) error {
	script, err := h.state.batch(now, next)
	if err != nil {
		return err
	}
	if next.Live && len(h.keys) > 0 {
		var elements strings.Builder
		if err = h.plan().writeElements(ctx, h.keys, &elements); err != nil {
			return err
		}
		script += elements.String()
	}
	j := h.state
	j.Next = next
	if err = h.save(j); err != nil {
		return err
	}
	h.state.Next = next
	_, applyErr := returnCommand(ctx, script, "nft", "-f", "-")
	// Cancellation may race a kernel commit. Resolve before admitting flows.
	verify, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	defer cancel()
	committed, err := h.resolveNFT(verify)
	if err != nil {
		return errors.Join(applyErr, err)
	}
	if committed {
		return nil
	}
	if applyErr != nil {
		return applyErr
	}
	return guardConflict()
}

func (h *linuxSourceHost) resolveNFT(ctx context.Context) (bool, error) {
	j := h.state
	next := j.Next
	if next == nil {
		return false, nil
	}
	plan := ipSourceObjects{cfg: j.Config, token: j.Token}
	var now sourceInspection
	if err := plan.inspectNFT(ctx, &now); err != nil {
		return false, err
	}
	committed := next.Guard.owns(now.guard) || next.Guard.Token == "" && now.guard == ""
	if !committed && now.guard != "" && now.guard != j.Guard.Snapshot && !flushedTable(j.Guard.Snapshot, now.guard) {
		return false, guardConflict()
	}
	if committed {
		j.Guard = next.Guard
		j.Guard.Snapshot = now.guard
		if next.Live {
			plan.cfg.DedicatedUDP = next.Targets
			actual := now.objects[returnNFT]
			if actual != "" && !plan.ownsNFT(actual) {
				return false, conflict(ErrOwnerConflict, "nft table")
			}
			j.Config = plan.cfg
			j.Owned[returnNFT] = actual
		}
		if j.Token == "" && j.Guard.Token == "" {
			j.Namespace = ""
		}
	}
	j.Next = nil
	if err := h.save(j); err != nil {
		return false, err
	}
	h.setState(j)
	return committed, nil
}

func (h *linuxSourceHost) ensureGuard(ctx context.Context) (bool, error) {
	g := h.state.Guard
	ports := udpPorts(g.Ports, h.state.Config.DedicatedUDP)
	if len(ports) == 0 {
		return false, nil
	}
	var now sourceInspection
	if err := (&ipSourceObjects{}).inspectNFT(ctx, &now); err != nil {
		return false, err
	}
	if now.guard != "" && now.guard == g.Snapshot && slices.Equal(ports, g.Ports) {
		return false, nil
	}
	next := udpChange{Guard: udpGuard{Ports: ports, Token: newToken()}}
	return true, h.updateNFT(ctx, now, &next)
}

func (h *linuxSourceHost) removeGuard(ctx context.Context) error {
	var now sourceInspection
	if err := (&ipSourceObjects{}).inspectNFT(ctx, &now); err != nil {
		return err
	}
	if h.state.Guard.Token == "" {
		if now.guard != "" {
			return guardConflict()
		}
		return nil
	}
	return h.updateNFT(ctx, now, &udpChange{})
}
