//go:build !linux || android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// open is the platform implementation of Open.
func open(ctx context.Context, cfg Config) (*Dialer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_ = cfg // Linux validates it; other platforms cannot open at all.
	return nil, fmt.Errorf("sourcereturn: requires Linux: %w", errors.ErrUnsupported)
}

// recoverState is the platform implementation of Recover.
func recoverState(ctx context.Context, stateDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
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
