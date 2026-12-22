package sourcereturn

import (
	"context"
	"net/netip"
)

// Targets is the current admission list. Reserve all required local TCP
// endpoints and LANs at Open. Local UDP reservations can also grow live.
type Targets struct {
	DedicatedTCP, DedicatedUDP []netip.AddrPort
	Forwarded                  []Forwarded
}

// SetTargets replaces all active endpoint lists. It aborts only connections
// that lose authorization, keeping the original reservations until Close.
func (s *Dialer) SetTargets(ctx context.Context, targets Targets) error {
	return s.updateTargets(ctx, targets, false)
}

// SetUDP updates only the local UDP list for existing callers.
// New applications can replace all lists together with SetTargets.
func (s *Dialer) SetUDP(ctx context.Context, targets []netip.AddrPort) error {
	return s.updateTargets(ctx, Targets{DedicatedUDP: targets}, true)
}

func (s *Dialer) updateTargets(ctx context.Context, targets Targets, udpOnly bool) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.pending.Done()
	s.targetsMu.Lock()
	defer s.targetsMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if udpOnly {
		targets.DedicatedTCP = s.cfg.DedicatedTCP
		targets.Forwarded = s.cfg.Forwarded
	}
	return s.setTargets(ctx, targets)
}
