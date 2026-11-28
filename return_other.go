//go:build !linux || android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// requirePlatform rejects every operation: source return needs Linux.
func requirePlatform() error {
	return fmt.Errorf("sourcereturn: requires Linux: %w", errors.ErrUnsupported)
}

func openSourceHost(_ context.Context, _ Config) (sourceHost, error) {
	return nil, errors.ErrUnsupported
}

func recoverHost(_ context.Context, stateDir string) error {
	unsupported := fmt.Errorf("sourcereturn: recovery requires Linux: %w", errors.ErrUnsupported)
	if !filepath.IsAbs(stateDir) {
		return unsupported
	}
	// Distinguish an ordinary disabled startup from a stranded Linux journal.
	_, err := os.Lstat(filepath.Join(stateDir, returnJournal))
	if err != nil {
		return errors.Join(unsupported, err)
	}
	return fmt.Errorf("%w: journal requires recovery in the original Linux network namespace", errors.ErrUnsupported)
}
