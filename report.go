package sourcereturn

import (
	"context"
	"fmt"
	"net/netip"
)

// Resources is a concrete allocation. MarkBit is a value, not a bit index.
type Resources struct {
	// UDPGuardTable names the separate inet table for late replies.
	UDPGuardTable                     string
	Table, Priority, MarkBit, LANMark uint32
}

// Reservations excludes resources used by other applications, including
// marks that are not visible in the current kernel tables.
type Reservations struct {
	Tables, Priorities []uint32
	MarkMask           uint32
}

// Resources returns the routing allocation and any UDP guard, even after Close.
func (s *Dialer) Resources() Resources {
	r := Resources{Table: s.cfg.Table, Priority: s.cfg.Priority, MarkBit: s.cfg.MarkBit, LANMark: s.cfg.LANMark}
	if s.guarded.Load() {
		r.UDPGuardTable = guardName
	}
	return r
}

// ReasonError is a stable diagnostic code for errors.Is.
type ReasonError string

// Diagnostic codes identify the failed check independently of tool output.
const (
	ErrPortInUse        ReasonError = "visitor_port_in_use"
	ErrToolMissing      ReasonError = "tool_missing"
	ErrPermissionDenied ReasonError = "permission_denied"
	ErrStrictRPF        ReasonError = "strict_rp_filter"
	ErrNoRoute          ReasonError = "no_route"
	ErrNotLocal         ReasonError = "target_not_local"
	ErrMarkInUse        ReasonError = "mark_in_use"
	ErrTableInUse       ReasonError = "table_in_use"
	ErrPriorityInUse    ReasonError = "priority_in_use"
	ErrTargetConflict   ReasonError = "target_conflict"
	ErrReloadLimit      ReasonError = "firewall_reload_limit"
	ErrOwnerConflict    ReasonError = "owner_conflict"
	ErrCleanupRequired  ReasonError = "cleanup_required"
	ErrTemporary        ReasonError = "temporarily_unavailable"
	ErrCheckFailed      ReasonError = "check_failed"
)

func (r ReasonError) Error() string { return string(r) }

// CheckError identifies the tool, rule, resource or endpoint behind a ReasonError.
// Use errors.As for details. The original error remains available via Unwrap.
type CheckError struct {
	Reason ReasonError
	Object string
	Err    error
}

func (p *CheckError) Error() string { return fmt.Sprintf("%s (%s): %v", p.Reason, p.Object, p.Err) }
func (p *CheckError) Unwrap() error { return p.Err }

// Is matches the diagnostic code without hiding the underlying cause.
func (p *CheckError) Is(target error) bool { return target == p.Reason }

// CleanupStatus describes the last recorded owner. Pending includes live
// owners and interrupted setup or removal. A retained UDP guard alone is not pending.
type CleanupStatus struct {
	Objects        []string
	Resources      Resources
	Pending, Marks bool
}

// TargetCheck covers one endpoint and an optional same-family source.
// An invalid Source means no route sample was supplied for this family.
type TargetCheck struct {
	Protocol string
	Target   netip.AddrPort
	Source   netip.Addr
	Err      error
}

// FamilyCheck groups checks for one native IP version (4 or 6).
// Err covers the entire family. Inspect Targets for individual failures.
type FamilyCheck struct {
	Version int
	Targets []TargetCheck
	Err     error
}

// Report is an advisory snapshot. The returned error joins all failures.
// Shared failures apply to every family and target.
type Report struct {
	Resources Resources
	Cleanup   CleanupStatus
	Families  []FamilyCheck
	Shared    error
}

// Preview checks the current namespace without claiming or changing it.
// Supply authorized client addresses to check ordinary reply routes.
// DialContext and DialUDP verify marked routes after installation.
func Preview(ctx context.Context, cfg Config, sources ...netip.Addr) (Report, error) {
	return preview(ctx, cfg, sources)
}

func failedReport(err error) (Report, error) { return Report{Shared: err}, err }

// CleanupErr reports the last cleanup failure separately from the cause
// of withdrawal. Wait for Done before checking the final attempt.
func (s *Dialer) CleanupErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cleanupErr
}

// InspectCleanup reads the journal without locking, recovering or writing it.
func InspectCleanup(stateDir string) (CleanupStatus, error) { return inspectCleanup(stateDir) }
