//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
)

// A before-image of every occupied identity is obtained in one preflight.
// Admission requires all reserved identities vacant. Snapshots after creation
// include exact attributes and, for nft, all children and their handles.
type sourceObjects [returnNFT + 1]string

const (
	returnRoute = iota
	returnRule
	returnRoute6
	returnRule6
	returnNFT
)

func objectName(index int) string {
	return [...]string{"IPv4 route", "IPv4 rule", "IPv6 route", "IPv6 rule", "nft table"}[index]
}

// Identity snapshots and conflicts with other objects serve different
// decisions: a conflict fences admission but cannot erase readback of
// the private objects we still have to release.
type sourceInspection struct {
	objects  sourceObjects
	conflict error
}

type objectDriver interface {
	inspect(ctx context.Context) (sourceInspection, error)
	add(ctx context.Context, kind int) error
	remove(ctx context.Context, kind int, snapshot string) error
	owns(kind int, snapshot string) bool
}

type sourceJournal struct {
	Namespace string
	Config    Config
	Token     string
	Owned     sourceObjects
	// Pending records the create before its acknowledgement. A process
	// death before readback never justifies deletion by shape alone.
	Pending int // object index plus one, or zero
	// Active means this plan may have labelled conntrack entries.
	Active bool
}

type returnObjects struct {
	driver objectDriver
	state  sourceJournal
	save   func(sourceJournal) error
}

func (r *returnObjects) install(ctx context.Context) (bool, error) {
	observed, err := r.driver.inspect(ctx)
	if err != nil {
		return false, err
	}
	if observed.conflict != nil {
		return false, observed.conflict
	}
	now := observed.objects
	for i, s := range now {
		if s != "" && s != r.state.Owned[i] {
			return false, fmt.Errorf("%w: %s occupied or replaced", ErrConflict, objectName(i))
		}
	}
	restored := false
	for i, s := range now {
		if s != "" || !r.state.Config.wants(i) {
			continue
		}
		r.state.Pending = i + 1
		if err = r.save(r.state); err != nil {
			return restored, err
		}
		if err = r.driver.add(ctx, i); err != nil {
			return restored, err
		}
		updated, e := r.driver.inspect(ctx)
		if e != nil {
			return restored, e
		}
		if !r.driver.owns(i, updated.objects[i]) {
			return restored, fmt.Errorf("%w: %s failed ownership verification after add", ErrConflict, objectName(i))
		}
		r.state.Owned[i] = updated.objects[i]
		r.state.Pending = 0
		if err = r.save(r.state); err != nil {
			return restored, err
		}
		if updated.conflict != nil {
			return true, updated.conflict
		}
		// Keep the before-image of all other identities stable through the
		// install. A successful create does not establish continued ownership
		// of a rule or route that was replaced while we were adding it.
		now[i] = updated.objects[i]
		if updated.objects != now {
			return true, fmt.Errorf("%w: objects changed during installation", ErrConflict)
		}
		restored = true
	}
	return restored, nil
}

func (r *returnObjects) undo(ctx context.Context) error {
	var errs []error
	for i := len(r.state.Owned) - 1; i >= 0; i-- {
		if r.state.Owned[i] == "" && r.state.Pending != i+1 {
			continue
		}
		if err := r.removeOwned(ctx, i); err != nil {
			errs = append(errs, err)
			continue
		}
		r.state.Owned[i] = ""
		if r.state.Pending == i+1 {
			r.state.Pending = 0
		}
		if err := r.save(r.state); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// removeOwned deletes object i when it is still the one this process owns,
// then reads it back. An object that is already gone counts as removed.
func (r *returnObjects) removeOwned(ctx context.Context, i int) error {
	observed, err := r.driver.inspect(ctx)
	if err != nil {
		return err
	}
	now := observed.objects[i]
	switch {
	case now == "":
		return nil
	case now != r.state.Owned[i] && (r.state.Pending != i+1 || !r.driver.owns(i, now)):
		return fmt.Errorf("%w: retained %s with unverified owner or content", ErrConflict, objectName(i))
	}
	if err = r.driver.remove(ctx, i, now); err != nil {
		return err
	}
	after, err := r.driver.inspect(ctx)
	if err != nil {
		return err
	}
	if after.objects[i] != "" {
		return fmt.Errorf("%w: %s still present after removal", ErrConflict, objectName(i))
	}
	return nil
}

// release also withdraws owned routing objects when mark cleanup is
// ambiguous. The active journal then survives until the marked flows
// expire. An empty post-undo snapshot never reauthorizes clearing marks.
func (r *returnObjects) release(ctx context.Context, clearMarks func(verified bool) error) error {
	var markErr error
	if r.state.Active {
		observed, err := r.driver.inspect(ctx)
		if err != nil {
			markErr = err
		} else {
			verified := observed.conflict == nil && observed.objects == r.state.Owned
			for i, s := range r.state.Owned {
				verified = verified && (!r.state.Config.wants(i) || s != "")
			}
			markErr = clearMarks(verified)
			if markErr == nil {
				r.state.Active = false
				markErr = r.save(r.state)
			}
		}
	}
	return errors.Join(markErr, r.undo(ctx))
}
