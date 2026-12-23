//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"maps"
	"testing"

	"golang.org/x/sys/unix"
)

const half = "half"

// ledgerFixture is a host with named objects and a durable copy of the record.
type ledgerFixture struct {
	host, partial, owned, saved map[string]string
	pending                     string
	failAfterWrite              error
}

func (*ledgerFixture) Keys() []string             { return []string{"a", "b"} }
func (*ledgerFixture) Wants(string) bool          { return true }
func (*ledgerFixture) Describe(key string) string { return key }
func (f *ledgerFixture) Inspect(context.Context) (Observation[string], error) {
	return Observation[string]{Objects: maps.Clone(f.host), Partial: maps.Clone(f.partial)}, nil
}

func (f *ledgerFixture) Add(_ context.Context, key, partial string, wrote *bool) error {
	*wrote = true
	if err := f.failAfterWrite; err != nil {
		f.failAfterWrite = nil
		f.partial[key] = half
		return err
	}
	if partial != f.partial[key] {
		return ErrInvalid
	}
	delete(f.partial, key)
	f.host[key] = "own " + key
	return nil
}

func (f *ledgerFixture) Remove(_ context.Context, key, _ string) error {
	delete(f.host, key)
	delete(f.partial, key)
	return nil
}
func (*ledgerFixture) Owns(key, snapshot string) bool { return snapshot == "own "+key }
func (*ledgerFixture) Remains(_, recorded, current string) bool {
	return current == half || current == "empty "+recorded
}
func (f *ledgerFixture) Owned(key string) string       { return f.owned[key] }
func (f *ledgerFixture) SetOwned(key, snapshot string) { f.owned[key] = snapshot }
func (f *ledgerFixture) Pending() (string, bool)       { return f.pending, f.pending != "" }
func (f *ledgerFixture) SetPending(key string)         { f.pending = key }
func (f *ledgerFixture) ClearPending()                 { f.pending = "" }
func (f *ledgerFixture) Save() error                   { f.saved = maps.Clone(f.owned); return nil }

func newLedgerFixture() (*ledgerFixture, Ledger[string]) {
	f := &ledgerFixture{host: map[string]string{}, partial: map[string]string{}, owned: map[string]string{}}
	return f, Ledger[string]{Driver: f, Record: f}
}

func TestLedgerCompletesPartialObject(t *testing.T) {
	f, l := newLedgerFixture()
	f.failAfterWrite = unix.EEXIST
	if wrote, err := l.Install(t.Context()); !wrote || !errors.Is(err, ErrMissing) {
		t.Fatal("interrupted creation", wrote, err)
	}
	if f.pending != "a" {
		t.Fatal("intent not recorded", f.pending)
	}
	if wrote, err := l.Install(t.Context()); !wrote || err != nil || f.pending != "" {
		t.Fatal(wrote, err, f.pending)
	}
	if wrote, err := l.Install(t.Context()); wrote || err != nil {
		t.Fatal("changed a complete installation", wrote, err)
	}
	if !maps.Equal(f.saved, f.host) {
		t.Fatal(f.saved, f.host)
	}
}

func TestLedgerRemovesResidueButNotForeign(t *testing.T) {
	f, l := newLedgerFixture()
	if _, err := l.Install(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.host["a"], f.host["b"] = "empty own a", "other"
	if err := l.Undo(t.Context()); !errors.Is(err, ErrOwnerConflict) {
		t.Fatal(err)
	}
	if len(f.host) != 1 || f.host["b"] != "other" || f.saved["a"] != "" || f.saved["b"] == "" {
		t.Fatal("wrong object removed", f.host, f.saved)
	}
	// The foreign object left. Nothing remains to be removed.
	delete(f.host, "b")
	if err := l.Undo(t.Context()); err != nil || f.saved["b"] != "" {
		t.Fatal(err, f.saved)
	}
}

// What only looks like a part of the own object is never removed.
func TestLedgerKeepsForeignRemains(t *testing.T) {
	f, l := newLedgerFixture()
	f.failAfterWrite = unix.EEXIST
	if _, err := l.Install(t.Context()); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	f.partial["a"] = "half of another"
	if err := l.Undo(t.Context()); !errors.Is(err, ErrOwnerConflict) || f.partial["a"] == "" || f.pending != "a" {
		t.Fatal(err, f.partial, f.pending)
	}
	f.partial["a"] = half
	if err := l.Undo(t.Context()); err != nil || len(f.partial) != 0 || f.pending != "" {
		t.Fatal(err, f.partial, f.pending)
	}
}
