//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"

	"github.com/djylb/sourcereturn/netown"

	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/djylb/cfgfile/statefile"
	"golang.org/x/sys/unix"
)

func TestJournalIdentity(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // This unit test may never invoke a host administration tool.
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*sourceJournal)
		want error
	}{
		{"different namespace", func(j *sourceJournal) { j.Namespace = strings.TrimSpace(string(boot)) + "/net:[0]" }, ErrConflict},
		{"invalid boot id", func(j *sourceJournal) { j.Namespace = strings.Repeat("?", 36) + "/" + ns }, ErrInvalid},
		{"invalid namespace", func(j *sourceJournal) { j.Namespace = strings.TrimSpace(string(boot)) + "/elsewhere" }, ErrInvalid},
		{"old boot", func(j *sourceJournal) { j.Namespace = "00000000-0000-0000-0000-000000000000/" + ns }, nil},
		{"unresolved table", func(j *sourceJournal) { j.Config.Table = 0 }, ErrInvalid},
		{"unresolved priority", func(j *sourceJournal) { j.Config.Priority = 0 }, ErrInvalid},
		{"unresolved mark", func(j *sourceJournal) { j.Config.MarkBit = 0 }, ErrInvalid},
		{"invalid token", func(j *sourceJournal) { j.Token = "0" }, ErrInvalid},
		{"invalid pending", func(j *sourceJournal) { j.Pending = len(sourceObjects{}) + 1 }, ErrInvalid},
		{"mismatched directory", func(j *sourceJournal) { j.Config.StateDir = filepath.Dir(j.Config.StateDir) }, ErrInvalid},
		{"invalid readback", func(j *sourceJournal) { j.Owned[returnNFT] = "table inet something {}" }, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			j := sourceJournal{Config: systemConfig(dir), Namespace: strings.TrimSpace(string(boot)) + "/" + ns, Token: strings.Repeat("0", 32)}
			tc.edit(&j)
			var b bytes.Buffer
			if e := gob.NewEncoder(&b).Encode(j); e != nil {
				t.Fatal(e)
			}
			file := filepath.Join(dir, returnJournal)
			if e := os.WriteFile(file, b.Bytes(), 0600); e != nil {
				t.Fatal(e)
			}
			// All these identities must be resolved before any kernel operation.
			h := linuxSourceHost{files: statefile.OSFS{Root: dir}, dir: dir}
			_, e := h.recover(t.Context())
			if !errors.Is(e, tc.want) {
				t.Fatal(e)
			}
			content, e := h.files.ReadFile(returnJournal)
			if tc.want == nil {
				if status, err := InspectCleanup(dir); err != nil || status.Pending || status.Resources != j.Config.resources() {
					t.Fatal(status, err)
				}
			} else if e != nil || !bytes.Equal(b.Bytes(), content) {
				t.Fatal("modified foreign or corrupt journal", e)
			}
		})
	}
}

func TestTrackedEndpointClassification(t *testing.T) {
	cfg := systemConfig(t.TempDir())
	flow := netown.Flow{Protocol: unix.IPPROTO_TCP, Target: cfg.DedicatedTCP[0]}
	if !ownedFlow(flow, cfg) {
		t.Fatal("ignored dedicated endpoint")
	}
	flow.Zone = 1
	if ownedFlow(flow, cfg) {
		t.Fatal("adopted different zone")
	}
	flow.Zone = 0
	flow.Protocol = unix.IPPROTO_UDP
	if ownedFlow(flow, cfg) {
		t.Fatal("adopted UDP")
	}
}

func TestRoutingInspectionRejectsUnknownIdentities(t *testing.T) {
	p := ipSourceObjects{cfg: systemConfig(t.TempDir())}
	for _, rec := range []netown.RoutingRecord{nil, {netown.PriorityField: json.RawMessage(`"?"`)}, {netown.PriorityField: json.RawMessage("100"), "table": json.RawMessage(`"unknown"`)}} {
		var now sourceInspection
		if err := p.record(&now, "-4", returnRule, rec); !errors.Is(err, ErrInvalid) {
			t.Fatal(rec, err)
		}
	}
}
