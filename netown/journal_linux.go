//go:build linux && !android

package netown

import (
	"bytes"
	"crypto/rand"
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

// Files supplies atomic, durable replacement in a trusted state directory.
type Files interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte, mode fs.FileMode) error
	SyncDir(name string) error
}

// Journal keeps one gob encoded value of type T in a file.
type Journal[T any] struct {
	Files Files
	Name  string
}

// Load decodes the file and reports whether it exists. A missing file is no error.
func (j Journal[T]) Load() (T, bool, error) {
	var state T
	b, err := j.Files.ReadFile(j.Name)
	if errors.Is(err, fs.ErrNotExist) {
		return state, false, nil
	}
	if err != nil {
		return state, false, err
	}
	if err = gob.NewDecoder(bytes.NewReader(b)).Decode(&state); err != nil {
		return state, true, fmt.Errorf("%w: journal: %w", ErrInvalid, err)
	}
	return state, true, nil
}

// Save replaces the file durably.
func (j Journal[T]) Save(state T) error {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(state); err != nil {
		return err
	}
	if err := j.Files.WriteFile(j.Name, b.Bytes(), journalMode); err != nil {
		return err
	}
	return j.Files.SyncDir(".")
}

// Origin names the boot and the network namespace that recorded objects
// belong to. Kernel handles mean nothing outside of them.
func Origin() (string, error) {
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return "", err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(boot)) + "/" + ns, nil
}

// SameBoot checks a recorded origin against the current one. After a
// reboot it returns false, and none of the recorded objects exists any
// more. An origin in another namespace of the same boot is an ErrConflict.
func SameBoot(recorded, current string) (bool, error) {
	boot, ns, valid := strings.Cut(recorded, "/")
	digits, prefix := strings.CutPrefix(ns, "net:[")
	digits, suffix := strings.CutSuffix(digits, "]")
	_, numberErr := strconv.ParseUint(digits, 10, 64)
	if !valid || !prefix || !suffix || numberErr != nil || !validBootID(boot) {
		return false, fmt.Errorf("%w: invalid journal namespace", ErrInvalid)
	}
	if now, _, _ := strings.Cut(current, "/"); boot != now {
		return false, nil
	}
	if recorded != current {
		return false, fmt.Errorf("%w: journal belongs to another network namespace", ErrConflict)
	}
	return true, nil
}

func validBootID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil && len(b) == 16
}

// NewToken returns a random token that tells an owner's objects from
// others with the same name.
func NewToken() string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

// ValidToken checks the form of a token from [NewToken].
func ValidToken(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 32 && err == nil
}
