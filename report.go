package sourcereturn

import (
	"context"
	"net/netip"

	"github.com/djylb/sourcereturn/netown"
)

// Resources is a concrete allocation. MarkBit is a value, not a bit index.
type Resources struct {
	// UDPGuardTable names the separate inet table for late replies.
	UDPGuardTable                     string
	Table, Priority, MarkBit, LANMark uint32
}

// Resources returns the routing allocation and any UDP guard, even after Close.
func (s *Dialer) Resources() Resources {
	r := Resources{Table: s.cfg.Table, Priority: s.cfg.Priority, MarkBit: s.cfg.MarkBit, LANMark: s.cfg.LANMark}
	if s.guarded.Load() {
		r.UDPGuardTable = guardName
	}
	return r
}

// Reservations excludes resources used by other applications, including
// marks that are not visible in the current kernel tables.
type Reservations = netown.Reservations

// ReasonError is a stable diagnostic code for errors.Is.
type ReasonError = netown.ReasonError

// CheckError identifies the tool, rule, resource or endpoint behind a ReasonError.
// Use errors.As for details. The original error remains available via Unwrap.
type CheckError = netown.CheckError

// Diagnostic codes identify the failed check independently of tool output.
const (
	// ErrPortInUse means the exact address and port of the visitor are bound.
	ErrPortInUse ReasonError = "visitor_port_in_use"
	// ErrStrictRPF means strict IPv4 reverse path filtering on loopback.
	ErrStrictRPF ReasonError = "strict_rp_filter"
	// ErrNoRoute means there is no ordinary unicast route back to the client,
	// or the installed marked route does not work.
	ErrNoRoute ReasonError = "no_route"
	// ErrNotLocal means a dedicated endpoint has no address of this namespace.
	ErrNotLocal ReasonError = "target_not_local"
	// ErrTargetConflict means an endpoint overlaps with a destination
	// translation, with an address of this host or with another LAN.
	ErrTargetConflict ReasonError = "target_conflict"
	// ErrCleanupRequired means recorded state has to be recovered first.
	ErrCleanupRequired ReasonError = "cleanup_required"
	// ErrToolMissing means a firewall tool is not installed in a trusted path,
	// or the kernel lacks the feature that the error names.
	ErrToolMissing = netown.ErrToolMissing
	// ErrPermissionDenied means the process lacks a capability.
	ErrPermissionDenied = netown.ErrPermissionDenied
	// ErrMarkInUse means something else uses or reserves the packet mark.
	ErrMarkInUse = netown.ErrMarkInUse
	// ErrTableInUse means something else uses or reserves the routing table.
	ErrTableInUse = netown.ErrTableInUse
	// ErrPriorityInUse means something else uses or reserves the rule priority.
	ErrPriorityInUse = netown.ErrPriorityInUse
	// ErrReloadLimit means another program keeps removing the rules.
	ErrReloadLimit = netown.ErrReloadLimit
	// ErrOwnerConflict means another dialer runs, or a table with the name of
	// ours belongs to somebody else.
	ErrOwnerConflict = netown.ErrOwnerConflict
	// ErrTemporary means a pause or a full LAN set: try again later. See
	// Dialer.PauseErr for the cause.
	ErrTemporary = netown.ErrTemporary
	// ErrCheckFailed means the host could not be inspected.
	ErrCheckFailed = netown.ErrCheckFailed
)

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
//
// It returns a report even if a check fails. Shared holds what stops
// everything, Families what stops one IP version or endpoint. Its choice of
// resources is a proposal: only Open takes the locks and checks again.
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
