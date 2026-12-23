//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/djylb/sourcereturn/netown"
)

func preview(ctx context.Context, c Config, sources []netip.Addr) (Report, error) {
	if err := ctx.Err(); err != nil {
		return failedReport(err)
	}
	if err := c.Validate(); err != nil {
		return failedReport(err)
	}
	for _, src := range sources {
		if !src.IsGlobalUnicast() || src.Is4In6() || src.Zone() != "" || !c.AllowSource(src) {
			return failedReport(ErrDenied)
		}
	}
	if c.InterfaceAddrs == nil {
		c.InterfaceAddrs = SystemInterfaceAddrs
	}
	var journal sourceJournal
	var err error
	if c.StateDir != "" {
		journal, err = inspectJournal(c.StateDir)
		if err != nil || journal.Token != "" || journal.Next != nil {
			err = &CheckError{Reason: ErrCleanupRequired, Object: "journal", Err: errors.Join(ErrConflict, err)}
		}
	}
	c.Firewall = c.chooseFirewall(ctx)
	report := evaluate(ctx, c, journal, sources)
	report.Cleanup = journal.status()
	report.Cleanup.Pending = err != nil
	report.Shared = errors.Join(err, previewClaims(c.StateDir), report.Shared)
	return report, report.result()
}

// Both preview and the locked opener start with no private identities.
// Installation and recovery then inspect the selected identities exactly.
func evaluate(ctx context.Context, c Config, last sourceJournal, sources []netip.Addr) Report {
	if c.Firewall != "" && last.Guard.Token != "" {
		return Report{Shared: conflict(ErrTargetConflict, "retained native UDP guard requires nftables until explicitly removed")}
	}
	scan := c
	scan.Table, scan.Priority, scan.MarkBit = 0, 0, 0
	now, err := (&ipSourceObjects{cfg: scan}).inspect(ctx)
	u := now.used
	r := Report{Shared: errors.Join(netown.Diagnostic("routing and nftables", err), now.conflict)}
	if err == nil {
		err = u.external(ctx, c, false)
		r.Shared = errors.Join(r.Shared, netown.Diagnostic("external reservations", err))
	}
	if r.Shared == nil {
		r.Resources, err = u.choose(c, last.Preferred)
		r.Shared = err
	}
	if len(c.DedicatedUDP) > 0 || last.Guard.Token != "" {
		r.Resources.UDPGuardTable = guardName
		if now.guard != "" && now.guard != last.Guard.Snapshot {
			r.Shared = errors.Join(r.Shared, guardConflict())
		}
	}
	addrs, err := c.InterfaceAddrs()
	r.Shared = errors.Join(r.Shared, netown.Diagnostic("interface addresses", err))
	r.checkEndpoints(ctx, c, u, addrs, sources, true)
	return r
}

func (u *inventory) external(ctx context.Context, c Config, active bool) error {
	if err := u.UseTableNames(); err != nil {
		return err
	}
	if !active {
		// Later on, others respect the own announcement.
		if err := u.UseAnnounced(""); err != nil {
			return err
		}
	}
	if c.Firewall != "" {
		return nil
	}
	if err := u.legacy(ctx, c); err != nil {
		return err
	}
	if c.lanOnly() && c.LANMark == 0 {
		return nil
	}
	return u.tracked(ctx, c, active)
}

func (h *linuxSourceHost) checkConfig(ctx context.Context, c Config, active *Targets, u *inventory) error {
	startup := u != nil
	if u == nil {
		u = newInventory(c.Reserved)
	}
	if err := u.external(ctx, c, true); err != nil {
		return netown.Diagnostic("external reservations", err)
	}
	if _, err := u.choose(c, Resources{}); err != nil {
		return err
	}
	// Resource ownership spans the retained plan. Address and device
	// readiness belong only to the current or proposed admission list.
	if active == nil || !startup && len(active.DedicatedTCP)+len(active.DedicatedUDP) == 0 {
		return u.targetConflict(c)
	}
	addrs, err := h.interfaces()
	if err != nil {
		return err
	}
	r := Report{Resources: c.resources()}
	r.checkEndpoints(ctx, active.config(), u, addrs, nil, startup)
	return r.result()
}

func (r *Report) checkEndpoints(ctx context.Context, c Config, u *inventory, addrs, sources []netip.Addr, startup bool) {
	for i, kind := range []int{returnRoute, returnRoute6} {
		if !c.wants(kind) {
			continue
		}
		const ipv4, ipv6 = 4, 6
		f := FamilyCheck{Version: [...]int{ipv4, ipv6}[i]}
		if startup {
			if r.Shared == nil {
				f.Err = u.familyError(i)
			}
		}
		if i == 0 && c.wants(returnRule) {
			f.Err = errors.Join(f.Err, netown.Diagnostic("rp_filter", checkRPF()))
		}
		for _, group := range c.groups() {
			if group.lan && !startup || !hasFamily(group.targets, i == 1) {
				continue
			}
			var probe error
			if startup {
				probe = netown.Diagnostic(fmt.Sprintf("IPv%d transparent %s", f.Version, group.protocol), probeSocket(i == 1, r.Resources.MarkBit, group.protocol))
			}
			for _, ap := range group.targets {
				if ap.Addr().Is6() != (i == 1) {
					continue
				}
				checks := u.targetChecks(ctx, ap, group.protocol, group.device, addrs, sources, probe)
				f.Targets = append(f.Targets, checks...)
			}
		}
		r.Families = append(r.Families, f)
	}
}

func (u *inventory) targetChecks(ctx context.Context, ap netip.AddrPort, protocol, lan string, addrs, sources []netip.Addr, probe error) []TargetCheck {
	base := errors.Join(probe, u.blocked[endpoint{protocol, ap}])
	if lan != "" {
		if assigned(addrs, ap.Addr()) {
			base = errors.Join(base, conflict(ErrTargetConflict, ap.String()))
		}
		base = errors.Join(base, checkLAN(ctx, netip.Addr{}, ap, protocol, Resources{}, lan))
	} else if !assigned(addrs, ap.Addr()) {
		base = errors.Join(base, conflict(ErrNotLocal, ap.String()))
	}
	var checks []TargetCheck
	for _, src := range sources {
		if src.BitLen() != ap.Addr().BitLen() {
			continue
		}
		err := base
		if assigned(addrs, src) {
			err = errors.Join(err, ErrDenied)
		} else if err == nil {
			err = checkPath(ctx, src, ap, protocol, Resources{}, lan)
		}
		checks = append(checks, TargetCheck{Protocol: protocol, Target: ap, Source: src, Err: err})
	}
	if len(checks) == 0 {
		checks = append(checks, TargetCheck{Protocol: protocol, Target: ap, Err: base})
	}
	return checks
}

// Read the namespace socket listing without binding or connecting.
// Only the locked Open can establish exclusive ownership.
func previewClaims(dir string) error {
	claimed, err := netown.Claimed(claimName)
	if err != nil {
		return err
	}
	if claimed {
		return conflict(ErrOwnerConflict, "network namespace")
	}
	if dir == "" {
		return nil
	}
	dir = filepath.Clean(dir)
	for {
		info, e := os.Stat(dir)
		if errors.Is(e, fs.ErrNotExist) && filepath.Dir(dir) != dir {
			dir = filepath.Dir(dir)
			continue
		}
		if e != nil {
			return netown.Diagnostic("state directory", e)
		}
		if !info.IsDir() {
			return netown.Diagnostic("state directory", ErrInvalid)
		}
		const writeSearch = 3
		return netown.Diagnostic("state directory", syscall.Access(dir, writeSearch))
	}
}

func (r *Report) result() error {
	errs := make([]error, 1, len(r.Families)+1)
	errs[0] = r.Shared
	for _, f := range r.Families {
		errs = append(errs, f.Err)
		for _, target := range f.Targets {
			errs = append(errs, target.Err)
		}
	}
	return errors.Join(errs...)
}
