//go:build linux && !android

package sourcereturn

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/djylb/sourcereturn/netown"

	"github.com/djylb/cfgfile/statefile"
)

func (h *linuxSourceHost) recover(ctx context.Context) (string, error) {
	h.save = h.journal().Save
	ns, err := h.readJournal()
	if err != nil {
		return "", err
	}
	if h.state.Next != nil {
		if _, err = h.resolveNFT(ctx); err != nil {
			return "", err
		}
	}
	if h.state.Token == "" {
		return ns, nil
	}
	if err = h.cleanup(ctx); err != nil {
		return "", fmt.Errorf("recovery: %w", err)
	}
	return ns, nil
}

func (h *linuxSourceHost) readJournal() (string, error) {
	ns, err := netown.Origin()
	if err != nil {
		return "", err
	}
	j, found, err := h.journal().Load()
	if err != nil || !found {
		return ns, err
	}
	if err = h.loadJournal(j); err != nil {
		return "", err
	}
	if h.state.Token == "" && h.state.Guard.Token == "" {
		return ns, nil
	}
	sameBoot, err := netown.SameBoot(h.state.Namespace, ns)
	if err != nil {
		return "", err
	}
	if !sameBoot {
		h.state = h.state.afterReboot(ns)
	}
	return ns, nil
}

// Retain requested protection, never ownership of a previous kernel's
// handles. A same-name table restored by another service is foreign.
func (j *sourceJournal) afterReboot(ns string) sourceJournal {
	next := sourceJournal{Preferred: j.Preferred}
	if j.Token != "" {
		next.Preferred = j.Config.resources()
	}
	if j.Guard.Token != "" {
		next.Guard = j.Guard
		next.Guard.Snapshot = ""
		next.Config.StateDir = j.Config.StateDir
		next.Namespace = ns
	}
	return next
}

func (h *linuxSourceHost) journal() netown.Journal[sourceJournal] {
	return netown.Journal[sourceJournal]{Files: h.files, Name: returnJournal}
}

func (h *linuxSourceHost) loadJournal(j sourceJournal) error {
	if !j.validGuard(h.dir) {
		return fmt.Errorf("%w: invalid UDP guard journal", ErrInvalid)
	}
	if j.Token == "" {
		if j.Previous != nil || len(j.Positions) != 0 || !j.Preferred.valid() || j.Pending != 0 || j.Active || j.objects() != (sourceObjects{}) || (j.Namespace != "") != (j.Guard.Token != "") {
			return fmt.Errorf("%w: invalid preference journal", ErrInvalid)
		}
		h.state = j
		return nil
	}
	if !j.Config.resources().valid() || j.Config.StateDir != h.dir || j.Config.validateResources() != nil || !netown.ValidToken(j.Token) || j.Pending < 0 || j.Pending > len(sourceObjects{}) {
		return fmt.Errorf("%w: invalid owner journal", ErrInvalid)
	}
	p := j.plan(nil)
	if !p.validPositions() || p.previous != nil && (!p.previous.validPositions() || p.previous.cfg.validateResources() != nil) {
		return ErrInvalid
	}
	h.setState(j)
	for i, snapshot := range j.objects() {
		if snapshot != "" && !p.recorded(i, snapshot) && (!j.wants(i) || !h.driver.owns(i, snapshot)) {
			return fmt.Errorf("%w: invalid owned object in journal", ErrInvalid)
		}
	}
	if j.Pending != 0 && !j.wants(j.Pending-1) {
		return fmt.Errorf("%w: invalid pending object in journal", ErrInvalid)
	}

	return nil
}

// recorded accepts what a growth replaced, and the table of a version with
// other rules. The cleanup still compares the host with this snapshot.
func (p *ipSourceObjects) recorded(i int, snapshot string) bool {
	return p.previous != nil && p.previous.owns(i, snapshot) || i == returnNFT && p.signed(snapshot)
}

func (r Resources) valid() bool {
	return r.LANMark&(r.LANMark-1) == 0 && r.LANMark&r.MarkBit == 0 && r.Table != 0 && !netown.ReservedTable(r.Table) && r.Priority > 0 && r.Priority < netown.MainPriority && r.MarkBit != 0 && r.MarkBit&(r.MarkBit-1) == 0
}

func (g udpGuard) valid() bool {
	if g.Token == "" {
		return g.Snapshot == "" && len(g.Ports) == 0
	}
	if !netown.ValidToken(g.Token) || len(g.Ports) == 0 || !slices.Equal(g.Ports, udpPorts(g.Ports, nil)) {
		return false
	}
	for _, port := range g.Ports {
		if port.Port == 0 {
			return false
		}
	}
	return true
}

func (j *sourceJournal) validGuard(dir string) bool {
	g := j.Guard
	if !g.valid() || g.Token != "" && (j.Config.StateDir != dir || g.Snapshot != "" && !g.owns(g.Snapshot)) {
		return false
	}
	n := j.Next
	if n == nil {
		return true
	}
	if j.Pending != 0 || !n.Guard.valid() || n.Guard.Snapshot != "" {
		return false
	}
	if n.Guard.Token == "" {
		return j.Token == "" && g.Token != "" && !n.Live && len(n.Targets) == 0
	}
	if n.Guard.Token == g.Token || j.Token == "" && (g.Token == "" || n.Live) {
		return false
	}
	targets := j.Config.DedicatedUDP
	if n.Live {
		if validateTargets(udpProtocol, n.Targets) != nil || j.Owned[returnNFT] == "" {
			return false
		}
		targets = n.Targets
	}
	return slices.Equal(n.Guard.Ports, udpPorts(g.Ports, targets))
}

func (h *linuxSourceHost) finishJournal() error {
	j := sourceJournal{Preferred: h.state.Config.resources(), Guard: h.state.Guard}
	if j.Guard.Token != "" {
		j.Namespace = h.state.Namespace
		j.Config.StateDir = h.dir
	}
	if err := h.save(j); err != nil {
		return err
	}
	h.state = j
	return nil
}

func inspectJournal(dir string) (sourceJournal, error) {
	if !filepath.IsAbs(dir) {
		return sourceJournal{}, ErrInvalid
	}
	dir = filepath.Clean(dir)
	h := linuxSourceHost{files: statefile.OSFS{Root: dir, ReadOnly: true}, dir: dir}
	if _, err := h.readJournal(); err != nil {
		return sourceJournal{}, netown.Diagnostic("journal", err)
	}
	return h.state, nil
}

func inspectCleanup(dir string) (CleanupStatus, error) {
	j, err := inspectJournal(dir)
	if err != nil {
		return CleanupStatus{Pending: true}, err
	}
	return j.status(), nil
}

func (j *sourceJournal) status() CleanupStatus {
	status := CleanupStatus{Resources: j.Preferred, Pending: j.Token != "" || j.Next != nil, Marks: j.Active}
	if j.Token != "" {
		status.Resources = j.Config.resources()
	}
	if j.Guard.Token != "" || j.Next != nil {
		status.Resources.UDPGuardTable = guardName
	}
	if j.Next != nil {
		status.Objects = append(status.Objects, guardName)
	}
	for i, s := range j.objects() {
		if s != "" || j.Pending == i+1 {
			status.Objects = append(status.Objects, objectName(i))
		}
	}
	return status
}
