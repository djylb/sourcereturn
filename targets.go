package sourcereturn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
)

// Targets is the current admission list. SetTargets can extend existing
// local or LAN configurations without changing the routing allocation.
type Targets struct {
	DedicatedTCP, DedicatedUDP []netip.AddrPort
	Forwarded                  []Forwarded
}

// SetTargets replaces all active endpoint lists. It aborts only connections
// that lose authorization, keeping the original reservations until Close.
// After validation, withdrawals take effect even if additions fail. A newer
// update can supersede unpublished additions and cause context.Canceled.
//
// Unchanged connections continue. After a failure call it again with the
// complete list. A dialer opened for local endpoints or for LAN endpoints
// only cannot take the other kind later, and an endpoint cannot move to
// another LAN interface ([ErrTargetConflict]): close and open a new dialer.
// Removed TCP and LAN endpoints stay reserved until Close; keep removed UDP
// ports dedicated as well, since the guard covers them for late replies.
func (s *Dialer) SetTargets(ctx context.Context, targets Targets) error {
	return s.updateTargets(ctx, targets, false)
}

// SetUDP replaces the local UDP list while retaining local TCP and LAN targets.
// Use SetTargets to change all three lists together.
func (s *Dialer) SetUDP(ctx context.Context, targets []netip.AddrPort) error {
	return s.updateTargets(ctx, Targets{DedicatedUDP: targets}, true)
}

func (s *Dialer) updateTargets(ctx context.Context, targets Targets, udpOnly bool) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.pending.Done()
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.setTargets(ctx, targets, udpOnly)
}

// Each attempt holds an immutable admission snapshot. Only publication and
// revocation touch the shared map. Calls into the application run unlocked.
type attempt struct {
	endpoint
	cfg        Config
	targets    []netip.AddrPort
	lan        string
	cancel     context.CancelFunc
	generation uint64
	probe      bool
}

func (s *Dialer) startAttempt(ctx context.Context, proto string, targets []netip.AddrPort, probe bool) (*attempt, context.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.host == nil || s.fault != nil {
		return nil, ctx, errors.Join(net.ErrClosed, s.fault)
	}
	if err := ctx.Err(); err != nil {
		return nil, ctx, err
	}
	if err := s.pauseLocked(); err != nil {
		return nil, ctx, err
	}
	if len(targets) == 0 {
		return nil, ctx, ErrDenied
	}
	key := endpoint{proto, targets[0]}
	lan, _ := s.cfg.lan(proto, key.target)
	if probe && lan == "" {
		return nil, ctx, ErrDenied
	}
	if !probe && s.failed[key] {
		return nil, ctx, ErrNoReply
	}
	a := &attempt{endpoint: key, cfg: s.cfg, targets: slices.Clone(targets), lan: lan, probe: probe, generation: s.generation}
	if !a.allowed(s.cfg.targets()) {
		return nil, ctx, ErrDenied
	}
	child, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	if s.attempts == nil {
		s.attempts = make(map[*attempt]struct{})
	}
	s.attempts[a] = struct{}{}
	s.pending.Add(1)
	return a, child, nil
}

func (a *attempt) allowed(t Targets) bool {
	for _, ap := range a.targets {
		if !t.allows(a.protocol, ap, a.lan) {
			return false
		}
	}
	return true
}

func (s *Dialer) validateAttempt(ctx context.Context, a *attempt) error {
	if s.closed || s.fault != nil {
		return errors.Join(net.ErrClosed, s.fault)
	}
	if err := s.pauseLocked(); err != nil {
		return err
	}
	if s.generation != a.generation && !a.allowed(s.cfg.targets()) {
		return ErrDenied
	}
	if !a.probe && s.failed[a.endpoint] {
		return ErrNoReply
	}
	return ctx.Err()
}

func (s *Dialer) endAttempt(a *attempt) {
	a.cancel()
	s.mu.Lock()
	delete(s.attempts, a)
	s.mu.Unlock()
	s.pending.Done()
}

func (c Config) targets() Targets { return Targets{c.DedicatedTCP, c.DedicatedUDP, c.Forwarded} }

func (t Targets) allows(proto string, target netip.AddrPort, lan string) bool {
	if lan != "" {
		device, _ := (Config{Forwarded: t.Forwarded}).lan(proto, target)
		return device == lan
	}
	if proto == udpProtocol {
		return slices.Contains(t.DedicatedUDP, target)
	}
	return slices.Contains(t.DedicatedTCP, target)
}
