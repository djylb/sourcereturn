//go:build !linux || android

package sourcereturn

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryOnUnsupportedPlatform(t *testing.T) {
	if _, err := Open(t.Context(), Config{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := Recover(t.Context(), dir); !errors.Is(err, errors.ErrUnsupported) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	path := filepath.Join(dir, returnJournal)
	if err := os.WriteFile(path, []byte("Linux journal"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Recover(t.Context(), dir); !errors.Is(err, errors.ErrUnsupported) || errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("removed stranded journal", err)
	}
}
