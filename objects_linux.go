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
type sourceObjects [returnLAN6 + 1]string

const (
	returnRoute = iota
	returnRule
	returnRoute6
	returnRule6
	returnNFT
	returnLAN
	returnLAN6
)

func objectName(index int) string {
	return [...]string{"IPv4 route", "IPv4 rule", "IPv6 route", "IPv6 rule", "nft table", "IPv4 LAN rule", "IPv6 LAN rule"}[index]
}

// Identity snapshots and conflicts with other objects serve different
// decisions: a conflict fences admission but cannot erase readback of
// the private objects we still have to release.
type sourceInspection struct {
	partialLAN [2]string
	partial    bool
	guard      string
	used       *inventory
	objects    sourceObjects
	conflict   error
}

type objectDriver interface {
	inspect(ctx context.Context) (sourceInspection, error)
	add(ctx context.Context, kind int) error
	remove(ctx context.Context, kind int, snapshot string) error
	owns(kind int, snapshot string) bool
}

type sourceJournal struct {
	Previous  *previousPlan
	Positions map[string]int
	Guard     udpGuard
	Next      *udpChange
	Namespace string
	Config    Config
	Token     string
	// Keep the original five slots and pending numbers stable on disk.
	Owned [returnNFT + 1]string
	LAN   [2]string
	// Pending records the create before its acknowledgement. A process
	// death before readback never justifies deletion by shape alone.
	Pending int // object index plus one, or zero
	// Preferred conveys no ownership. Guard survives normal cleanup.
	Preferred Resources
	// Active means this plan may have labelled conntrack entries.
	Active bool
	// Extra families acquired by live updates stay routed until shutdown.
	Routed [2]bool
}

func (j *sourceJournal) objects() sourceObjects {
	var out sourceObjects
	copy(out[:], j.Owned[:])
	copy(out[returnLAN:], j.LAN[:])
	return out
}

func (j *sourceJournal) record(i int, value string) {
	if i < returnLAN {
		j.Owned[i] = value
	} else {
		j.LAN[i-returnLAN] = value
	}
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
	return r.installObserved(ctx, observed)
}

func (r *returnObjects) installObserved(ctx context.Context, observed sourceInspection) (bool, error) {
	var err error
	if observed.conflict != nil {
		return false, observed.conflict
	}
	now := observed.objects
	if err = r.verifyObserved(now); err != nil {
		return false, err
	}
	restored := false
	for i, s := range now {
		if s != "" || !r.state.wants(i) {
			continue
		}
		r.state.Pending = i + 1
		if err = r.save(r.state); err != nil {
			return restored, err
		}
		if p, ok := r.driver.(*ipSourceObjects); ok {
			// A multi-interface or dual-stack install can commit only a
			// prefix. Track acknowledgements on this writer alone.
			writer := *p
			writer.wrote = &restored
			if i >= returnLAN {
				err = writer.changeRouting(ctx, i, true, observed.partialLAN[i-returnLAN])
			} else {
				err = writer.add(ctx, i)
			}
		} else {
			err = r.driver.add(ctx, i)
		}
		if err != nil {
			return restored, mutationError(err)
		}
		restored = true
		updated, e := r.driver.inspect(ctx)
		if e != nil {
			return restored, e
		}
		if updated.objects[i] == "" && updated.conflict == nil {
			return restored, errMissing
		}
		if !r.driver.owns(i, updated.objects[i]) {
			return restored, r.ownerConflict(i, "failed verification after add")
		}
		r.state.record(i, updated.objects[i])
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
		if err = verifyStable(now, updated); err != nil {
			return true, err
		}
	}
	return restored, nil
}

func (r *returnObjects) undo(ctx context.Context) error {
	var errs []error
	for i := len(r.state.objects()) - 1; i >= 0; i-- {
		if r.state.objects()[i] == "" && r.state.Pending != i+1 {
			continue
		}
		if err := r.removeOwned(ctx, i); err != nil {
			errs = append(errs, err)
			continue
		}
		r.state.record(i, "")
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
	complete := i != returnNFT || !observed.partial && !flushedTable(r.state.Owned[returnNFT], now)
	if i >= returnLAN && observed.partialLAN[i-returnLAN] != "" {
		now = observed.partialLAN[i-returnLAN]
		complete = false
	}
	switch {
	case now == "" && complete:
		return nil
	case complete && now != r.state.objects()[i] && (r.state.Pending != i+1 || !r.driver.owns(i, now)):
		return r.ownerConflict(i, "retained due to unverified owner or content")
	}
	if err = r.driver.remove(ctx, i, now); err != nil {
		return err
	}
	after, err := r.driver.inspect(ctx)
	if err != nil {
		return err
	}
	if after.objects[i] != "" || i >= returnLAN && after.partialLAN[i-returnLAN] != "" || i == returnNFT && after.partial {
		return r.ownerConflict(i, "still present after removal")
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
			verified := observed.conflict == nil && observed.objects == r.state.objects()
			for i, s := range r.state.objects() {
				verified = verified && (!r.state.wants(i) || s != "")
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

func (r *returnObjects) ownerConflict(i int, detail string) error {
	c := r.state.Config
	return conflict(ErrOwnerConflict, fmt.Sprintf("%s (table %d, priority %d) %s", objectName(i), c.Table, c.Priority, detail))
}

func (j *sourceJournal) wants(i int) bool {
	return j.Config.wants(i) || i < returnNFT && j.Routed[i/returnRoute6]
}
func (r *returnObjects) verifyObserved(now sourceObjects) error {
	for i, s := range now {
		if s != "" && r.state.Pending == i+1 && r.driver.owns(i, s) {
			r.state.record(i, s)
			r.state.Pending = 0
			if err := r.save(r.state); err != nil {
				return err
			}
		}
		if s != "" && s != r.state.objects()[i] {
			return r.ownerConflict(i, "occupied or replaced")
		}
	}
	return nil
}
func verifyStable(now sourceObjects, updated sourceInspection) error {
	for k, old := range now {
		if old != "" && updated.objects[k] == "" {
			return errMissing
		}
	}
	if updated.objects != now {
		return conflict(ErrOwnerConflict, "objects changed during installation")
	}
	return nil
}
