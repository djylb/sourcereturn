//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"

	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/djylb/cfgfile/statefile"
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
			content, e := os.ReadFile(file) //nolint:gosec // The journal is a fixture under t.TempDir.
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
	for _, entry := range []struct {
		line string
		own  bool
	}{
		{"tcp 6 src=192.0.2.2 dst=192.0.2.1 sport=1024 dport=8080 src=192.0.2.1 dst=192.0.2.2 sport=8080 dport=1024 mark=20", true},
		{"tcp 6 dst=2001:db8::1 dport=8080 zone=0", true},
		{"tcp 6 dst=2001:db8::1 dport=8080 zone=1", false},
		{"tcp 6 dst=2001:db8::1 dport=8081", false},
		{"udp 17 dst=192.0.2.1 dport=8080", false},
		{"", false}, {"tcp 6 dport=42", false},
	} {
		if cfg.ownsFlow(entry.line) != entry.own {
			t.Errorf("tracked flow %q", entry.line)
		}
	}
}

func TestRoutingInspectionRejectsUnknownIdentities(t *testing.T) {
	p := ipSourceObjects{cfg: systemConfig(t.TempDir())}
	for _, rec := range []ipRecord{nil, {priorityField: json.RawMessage(`"?"`)}, {priorityField: json.RawMessage("100"), "table": json.RawMessage(`"unknown"`)}} {
		var now sourceInspection
		if err := p.record(&now, "-4", returnRule, rec); !errors.Is(err, ErrInvalid) {
			t.Fatal(rec, err)
		}
	}
}
