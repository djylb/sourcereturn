//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"slices"
)

// Observation is one reading of a driver's objects.
type Observation[K comparable] struct {
	// Objects holds a snapshot of each object found, with all attributes
	// and kernel handles. An absent object has no entry.
	Objects map[K]string
	// Partial holds the readable remains of an object that was installed
	// or removed in part, never empty. Such an object has no entry in
	// Objects.
	Partial map[K]string
	// Conflict forbids an installation. It never hides the objects,
	// because those must still be released.
	Conflict error
}

// Driver reads and changes the objects of one owner.
type Driver[K comparable] interface {
	// Keys lists all possible objects in the order of installation.
	Keys() []K
	// Wants reports whether the object belongs to the current plan.
	Wants(key K) bool
	// Describe names the object in an error.
	Describe(key K) string
	Inspect(ctx context.Context) (Observation[K], error)
	// Add creates an object, completing the partial remains if there are
	// any. It sets wrote after the first change, even if it fails later.
	Add(ctx context.Context, key K, partial string, wrote *bool) error
	Remove(ctx context.Context, key K, snapshot string) error
	// Owns verifies every attribute of a snapshot against the plan. After
	// a crash it alone decides whether an object without a recorded
	// snapshot is removed. It is asked after a failed Add too, when the
	// object may be somebody else's. The plan should therefore put
	// something into the object that nobody else writes, such as a token.
	// Where an object has no room for that, Owns must be false unless Add
	// of this very driver value succeeded.
	Owns(key K, snapshot string) bool
	// Remains reports whether current, which differs from the recorded
	// snapshot, is certainly what is left of the owner's object: a part
	// of an installation or removal, or the shell that an unrelated
	// reload leaves. Only then is it removed. In doubt it is foreign.
	Remains(key K, recorded, current string) bool
}

// Record is the durable state of a [Ledger].
type Record[K comparable] interface {
	// Owned returns the recorded snapshot, empty for none.
	Owned(key K) string
	SetOwned(key K, snapshot string)
	// Pending returns the object whose creation was not yet verified. A
	// crash in between never justifies a removal by shape alone.
	Pending() (K, bool)
	// SetPending records an intent. ClearPending ends it.
	SetPending(key K)
	ClearPending()
	Save() error
}

// Ledger installs, verifies and removes objects one by one. An intent is
// durable before each creation. An object is only removed when it equals
// the recorded snapshot, when the driver recognizes it as the remains of the
// recorded object, or when its creation was interrupted before the readback and
// the driver verifies that it is the owner's.
type Ledger[K comparable] struct {
	Driver Driver[K]
	Record Record[K]
}

func (l *Ledger[K]) conflict(key K, detail string) error {
	return Conflict(ErrOwnerConflict, l.Driver.Describe(key)+" "+detail)
}

func (l *Ledger[K]) pending(key K) bool {
	k, ok := l.Record.Pending()
	return ok && k == key
}

// Install creates the missing objects of the plan and reports whether it
// changed the host.
func (l *Ledger[K]) Install(ctx context.Context) (bool, error) {
	observed, err := l.Driver.Inspect(ctx)
	if err != nil {
		return false, err
	}
	return l.InstallObserved(ctx, observed)
}

// InstallObserved is [Ledger.Install] after a fresh reading.
func (l *Ledger[K]) InstallObserved(ctx context.Context, observed Observation[K]) (bool, error) {
	if observed.Conflict != nil {
		return false, observed.Conflict
	}
	if err := l.Verify(observed); err != nil {
		return false, err
	}
	restored := false
	// Keep the before-image of all other identities stable through the
	// install. A successful create does not establish continued ownership
	// of a rule or route that was replaced while we were adding it.
	now := make(map[K]string)
	for _, key := range l.Driver.Keys() {
		now[key] = observed.Objects[key]
	}
	for _, key := range l.Driver.Keys() {
		if now[key] != "" || !l.Driver.Wants(key) {
			continue
		}
		updated, err := l.create(ctx, key, observed.Partial[key], &restored)
		if err != nil {
			return restored, err
		}
		now[key] = updated.Objects[key]
		if err = l.stable(now, updated); err != nil {
			return true, err
		}
	}
	return restored, nil
}

func (l *Ledger[K]) create(ctx context.Context, key K, partial string, wrote *bool) (Observation[K], error) {
	var updated Observation[K]
	l.Record.SetPending(key)
	err := l.Record.Save()
	if err != nil {
		return updated, err
	}
	if err = l.Driver.Add(ctx, key, partial, wrote); err != nil {
		return updated, MutationError(err)
	}
	*wrote = true
	if updated, err = l.Driver.Inspect(ctx); err != nil {
		return updated, err
	}
	if updated.Objects[key] == "" && updated.Conflict == nil {
		return updated, ErrMissing
	}
	if !l.Driver.Owns(key, updated.Objects[key]) {
		return updated, l.conflict(key, "failed verification after add")
	}
	if err = l.acknowledge(key, updated.Objects[key]); err != nil {
		return updated, err
	}
	return updated, updated.Conflict
}

func (l *Ledger[K]) acknowledge(key K, snapshot string) error {
	l.Record.SetOwned(key, snapshot)
	l.Record.ClearPending()
	return l.Record.Save()
}

// Verify compares an observation with the record. It acknowledges a
// creation that was interrupted before its readback.
func (l *Ledger[K]) Verify(observed Observation[K]) error {
	for _, key := range l.Driver.Keys() {
		s := observed.Objects[key]
		if s == "" {
			continue
		}
		if l.pending(key) && l.Driver.Owns(key, s) {
			if err := l.acknowledge(key, s); err != nil {
				return err
			}
		}
		if s != l.Record.Owned(key) {
			return l.conflict(key, "occupied or replaced")
		}
	}
	return nil
}

func (l *Ledger[K]) stable(now map[K]string, updated Observation[K]) error {
	var changed error
	for _, key := range l.Driver.Keys() {
		current := updated.Objects[key]
		if now[key] != "" && current == "" {
			return ErrMissing
		}
		if current != now[key] {
			changed = Conflict(ErrOwnerConflict, "objects changed during installation")
		}
	}
	return changed
}

// Undo removes all recorded objects in reverse order. It continues after
// an error and keeps the record of what it could not remove.
func (l *Ledger[K]) Undo(ctx context.Context) error {
	var errs []error
	for _, key := range slices.Backward(l.Driver.Keys()) {
		errs = append(errs, l.Remove(ctx, key))
	}
	return errors.Join(errs...)
}

// Remove deletes one recorded object and its record.
func (l *Ledger[K]) Remove(ctx context.Context, key K) error {
	if l.Record.Owned(key) == "" && !l.pending(key) {
		return nil
	}
	if err := l.remove(ctx, key); err != nil {
		return err
	}
	l.Record.SetOwned(key, "")
	if l.pending(key) {
		l.Record.ClearPending()
	}
	return l.Record.Save()
}

// remove deletes the object when it is still the one this owner created,
// then reads it back. An object that is already gone counts as removed.
func (l *Ledger[K]) remove(ctx context.Context, key K) error {
	observed, err := l.Driver.Inspect(ctx)
	if err != nil {
		return err
	}
	now, recorded := observed.Objects[key], l.Record.Owned(key)
	remains, partial := observed.Partial[key]
	if partial {
		now = remains
	}
	if now == "" {
		return nil
	}
	unacknowledged := !partial && l.pending(key) && l.Driver.Owns(key, now)
	if now != recorded && !unacknowledged && !l.Driver.Remains(key, recorded, now) {
		return l.conflict(key, "retained due to unverified owner or content")
	}
	if err = l.Driver.Remove(ctx, key, now); err != nil {
		return err
	}
	after, err := l.Driver.Inspect(ctx)
	if err != nil {
		return err
	}
	if _, partial = after.Partial[key]; partial || after.Objects[key] != "" {
		return l.conflict(key, "still present after removal")
	}
	return nil
}
