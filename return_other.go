//go:build !linux || android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const supported = false

func openSourceHost(context.Context, Reservation) (sourceHost, error) {
	return nil, errors.ErrUnsupported
}

// Recover requires Linux and the original network namespace.
func Recover(_ context.Context, stateDir string) error {
	unsupported := fmt.Errorf("transparent TCP recovery requires Linux: %w", errors.ErrUnsupported)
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
