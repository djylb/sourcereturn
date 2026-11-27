//go:build linux && !android

package sourcereturn

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

const journalMode = 0o600

// journalFiles supplies atomic, durable replacement in a trusted state directory.
type journalFiles interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte, mode fs.FileMode) error
	SyncDir(name string) error
	Remove(name string) error
}

func (h *linuxSourceHost) recover(ctx context.Context) (string, error) {
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return "", err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	ns = strings.TrimSpace(string(boot)) + "/" + ns
	h.save = func(j sourceJournal) error {
		var b bytes.Buffer
		if encodeErr := gob.NewEncoder(&b).Encode(j); encodeErr != nil {
			return encodeErr
		}
		if writeErr := h.files.WriteFile(returnJournal, b.Bytes(), journalMode); writeErr != nil {
			return writeErr
		}
		return h.files.SyncDir(".")
	}
	b, err := h.files.ReadFile(returnJournal)
	if errors.Is(err, fs.ErrNotExist) {
		return ns, nil
	}
	if err != nil {
		return "", err
	}
	if err = h.loadJournal(b); err != nil {
		return "", err
	}
	oldBoot, oldNet, valid := strings.Cut(h.state.Namespace, "/")
	digits, prefix := strings.CutPrefix(oldNet, "net:[")
	digits, suffix := strings.CutSuffix(digits, "]")
	_, numberErr := strconv.ParseUint(digits, 10, 64)
	if !valid || !prefix || !suffix || numberErr != nil || !validBootID(oldBoot) {
		return "", fmt.Errorf("%w: invalid journal namespace", fs.ErrInvalid)
	}
	if oldBoot != strings.TrimSpace(string(boot)) {
		return ns, h.removeJournal()
	}
	if h.state.Namespace != ns {
		return "", fmt.Errorf("%w: journal belongs to another network namespace", ErrConflict)
	}
	if err = h.cleanup(ctx); err != nil {
		return "", fmt.Errorf("transparent return recovery: %w", err)
	}
	return ns, nil
}

func (h *linuxSourceHost) loadJournal(b []byte) error {
	var j sourceJournal
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&j); err != nil {
		return err
	}
	if j.Config.StateDir != h.dir || j.Config.validateResources() != nil || len(j.Token) != 32 || j.Pending < 0 || j.Pending > len(j.Owned) {
		return fmt.Errorf("%w: invalid transparent return owner journal", fs.ErrInvalid)
	}
	if _, err := hex.DecodeString(j.Token); err != nil {
		return err
	}
	h.setState(j)
	for i, snapshot := range j.Owned {
		if snapshot != "" && (!j.Config.wants(i) || !h.driver.owns(i, snapshot)) {
			return fmt.Errorf("%w: invalid owned object in journal", fs.ErrInvalid)
		}
	}
	if j.Pending != 0 && !j.Config.wants(j.Pending-1) {
		return fmt.Errorf("%w: invalid pending object in journal", fs.ErrInvalid)
	}

	return nil
}

func validBootID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil && len(b) == 16
}

func (h *linuxSourceHost) removeJournal() error {
	if err := h.files.Remove(returnJournal); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return h.files.SyncDir(".")
}
