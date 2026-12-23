//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"

	"github.com/djylb/sourcereturn/netown"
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
	add(ctx context.Context, kind int, partial string, wrote *bool) error
	remove(ctx context.Context, kind int, snapshot string) error
	owns(kind int, snapshot string) bool
	remains(kind int, recorded, current string) bool
}

// partialChains stands for a part of the private chains of iptables. The
// removal compares each chain and jump itself.
const partialChains = "private chains"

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

// returnObjects adapts the numbered objects and the journal to the
// generic ownership engine.
type returnObjects struct {
	driver objectDriver
	state  sourceJournal
	save   func(sourceJournal) error
}

func (r *returnObjects) ledger() netown.Ledger[int] {
	return netown.Ledger[int]{Driver: r, Record: r}
}

func (*returnObjects) Keys() []int {
	return []int{returnRoute, returnRule, returnRoute6, returnRule6, returnNFT, returnLAN, returnLAN6}
}

func (r *returnObjects) Wants(i int) bool { return r.state.wants(i) }

func (r *returnObjects) Describe(i int) string {
	return fmt.Sprintf("%s (table %d, priority %d)", objectName(i), r.state.Config.Table, r.state.Config.Priority)
}

func (r *returnObjects) Inspect(ctx context.Context) (netown.Observation[int], error) {
	now, err := r.driver.inspect(ctx)
	return now.observation(), err
}

func (now *sourceInspection) observation() netown.Observation[int] {
	out := netown.Observation[int]{Objects: make(map[int]string), Partial: make(map[int]string), Conflict: now.conflict}
	for i, s := range now.objects {
		if s != "" {
			out.Objects[i] = s
		}
	}
	for i, s := range now.partialLAN {
		if s != "" {
			out.Partial[returnLAN+i] = s
		}
	}
	if now.partial {
		out.Partial[returnNFT] = partialChains
	}
	return out
}

func (r *returnObjects) Add(ctx context.Context, i int, partial string, wrote *bool) error {
	return r.driver.add(ctx, i, partial, wrote)
}

func (r *returnObjects) Remove(ctx context.Context, i int, snapshot string) error {
	return r.driver.remove(ctx, i, snapshot)
}

func (r *returnObjects) Owns(i int, snapshot string) bool { return r.driver.owns(i, snapshot) }

func (r *returnObjects) Remains(i int, recorded, current string) bool {
	return r.driver.remains(i, recorded, current)
}

func (r *returnObjects) Owned(i int) string              { return r.state.objects()[i] }
func (r *returnObjects) SetOwned(i int, snapshot string) { r.state.record(i, snapshot) }
func (r *returnObjects) Pending() (int, bool)            { return r.state.Pending - 1, r.state.Pending != 0 }
func (r *returnObjects) SetPending(i int)                { r.state.Pending = i + 1 }
func (r *returnObjects) ClearPending()                   { r.state.Pending = 0 }
func (r *returnObjects) Save() error                     { return r.save(r.state) }

func (r *returnObjects) install(ctx context.Context) (bool, error) {
	l := r.ledger()
	return l.Install(ctx)
}

func (r *returnObjects) installObserved(ctx context.Context, now sourceInspection) (bool, error) {
	l := r.ledger()
	return l.InstallObserved(ctx, now.observation())
}

func (r *returnObjects) undo(ctx context.Context) error {
	l := r.ledger()
	return l.Undo(ctx)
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

func (j *sourceJournal) wants(i int) bool {
	return j.Config.wants(i) || i < returnNFT && j.Routed[i/returnRoute6]
}
