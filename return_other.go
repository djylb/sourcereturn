//go:build !linux || android

package sourcereturn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
)

// Unsupported platforms have no monitor, update queue or LAN members.
type dialerPlatform struct{}
type flowBatch struct{}

func (*dialerPlatform) pauseLocked() error { return nil }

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

func preview(ctx context.Context, _ Config, _ []netip.Addr) (Report, error) {
	if err := ctx.Err(); err != nil {
		return failedReport(err)
	}
	return failedReport(errors.ErrUnsupported)
}

func inspectCleanup(stateDir string) (CleanupStatus, error) {
	if !filepath.IsAbs(stateDir) {
		return CleanupStatus{}, ErrInvalid
	}
	_, err := os.Lstat(filepath.Join(stateDir, returnJournal))
	if errors.Is(err, os.ErrNotExist) {
		return CleanupStatus{}, nil
	}
	return CleanupStatus{Pending: true}, errors.Join(errors.ErrUnsupported, err)
}

func (*Dialer) openUDP(_ context.Context, _ netip.AddrPort, _ *attempt, _ []netip.Addr) (UDPFlow, error) {
	return nil, errors.ErrUnsupported
}

func (*Dialer) setTargets(_ context.Context, _ Targets, _ bool) error { return errors.ErrUnsupported }
func removeUDPGuard(_ context.Context, _ string) error                { return errors.ErrUnsupported }
