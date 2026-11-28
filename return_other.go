//go:build !linux || android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Open completes host preflight and installation before it admits dials.
// The context bounds startup. The caller closes the dialer after stopping
// the service.
func Open(ctx context.Context, cfg Config) (*Dialer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_ = cfg // Linux validates it; other platforms cannot open at all.
	return nil, fmt.Errorf("sourcereturn: requires Linux: %w", errors.ErrUnsupported)
}

// Recover releases host state left by a crashed Dialer whose journal is in
// stateDir. Call it at startup, before Open, in the original network
// namespace; also call it when the feature has been disabled so stale state
// is removed. It is idempotent: a missing journal in an absolute directory
// returns nil on Linux. A relative stateDir matches ErrInvalid. On other
// operating systems it returns an error matching errors.ErrUnsupported.
func Recover(ctx context.Context, stateDir string) error {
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
