package netown

import (
	"errors"
	"fmt"
)

// hostError is a sentinel that a package on top of this one can wrap in a
// sentinel of its own. Errors of this package then match both.
type hostError string

func (e hostError) Error() string { return string(e) }

// Is matches a target that wraps e.
func (e hostError) Is(target error) bool {
	for target = errors.Unwrap(target); target != nil; target = errors.Unwrap(target) {
		if target == error(e) {
			return true
		}
	}
	return false
}

// ErrInvalid reports unreadable host state, an unknown tool or a damaged journal.
var ErrInvalid error = hostError("netown: invalid")

// ErrConflict reports that exclusive ownership cannot be established, or
// that the observed host state changed.
var ErrConflict error = hostError("netown: reservation conflict")

// ReasonError is a stable diagnostic code for errors.Is.
type ReasonError string

// Diagnostic codes identify the failed check independently of tool output.
const (
	ErrToolMissing      ReasonError = "tool_missing"
	ErrPermissionDenied ReasonError = "permission_denied"
	ErrMarkInUse        ReasonError = "mark_in_use"
	ErrTableInUse       ReasonError = "table_in_use"
	ErrPriorityInUse    ReasonError = "priority_in_use"
	ErrReloadLimit      ReasonError = "firewall_reload_limit"
	ErrOwnerConflict    ReasonError = "owner_conflict"
	ErrTemporary        ReasonError = "temporarily_unavailable"
	ErrCheckFailed      ReasonError = "check_failed"
	// ErrMissing reports that an owned object disappeared. Installing again restores it.
	ErrMissing ReasonError = "owned objects missing"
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

// Unwrap returns the original error.
func (p *CheckError) Unwrap() error { return p.Err }

// Is matches the diagnostic code without hiding the underlying cause.
func (p *CheckError) Is(target error) bool { return target == p.Reason }

// Conflict returns a [CheckError] that also matches [ErrConflict].
func Conflict(reason ReasonError, object string) error {
	return &CheckError{Reason: reason, Object: object, Err: ErrConflict}
}
