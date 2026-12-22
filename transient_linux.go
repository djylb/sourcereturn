//go:build linux && !android

package sourcereturn

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const backoffFactor = 2
const errMissing ReasonError = "owned objects missing"

func temporary(err error) bool {
	if err == nil || errors.Is(err, ErrOwnerConflict) || errors.Is(err, ErrReloadLimit) {
		return false
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		if exit.ProcessState != nil && exit.ExitCode() == -1 {
			return true
		}
		msg := strings.ToLower(string(exit.Stderr))
		for _, fragment := range []string{"no buffer space available", "interrupted system call", "xtables lock", "too many open files", "cannot allocate memory", "out of memory"} {
			if strings.Contains(msg, fragment) {
				return true
			}
		}
	}
	for _, cause := range []error{context.DeadlineExceeded, unix.EINTR, unix.ENOBUFS, unix.EAGAIN, unix.EBUSY, unix.EMFILE, unix.ENFILE, unix.ENOMEM, errMissing, ErrTemporary} {
		if errors.Is(err, cause) {
			return true
		}
	}
	var n net.Error
	return errors.As(err, &n) && n.Timeout()
}

func bounded(ctx context.Context, try func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	const maxDelay = 250 * time.Millisecond
	const initialDelay = 10 * time.Millisecond
	for delay := initialDelay; ; delay = min(backoffFactor*delay, maxDelay) {
		err := try(ctx)
		if !temporary(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(delay):
		}
	}
}

func xtRestore(ctx context.Context, tool, script string) error {
	wait := true
	return bounded(ctx, func(ctx context.Context) error {
		args := []string{"--noflush"}
		if wait {
			args = append(args, "-w", "1")
		}
		_, err := returnCommand(ctx, script, tool+"-restore", args...)
		exit, ok := errors.AsType[*exec.ExitError](err)
		if !ok {
			return err
		}
		msg := strings.ToLower(string(exit.Stderr))
		if wait && (strings.Contains(msg, "unrecognized option") || strings.Contains(msg, "invalid option") || strings.Contains(msg, "unknown option")) {
			wait = false
			return unix.EAGAIN
		}
		if exit.ExitCode() == 4 || strings.Contains(msg, "xtables lock") {
			return errors.Join(unix.EBUSY, err)
		}
		return err
	})
}

// A concurrent reload can remove a dependency between readback and
// application. Reinspect before deciding whether any identity is foreign.
func mutationError(err error) error {
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrToolMissing) {
		return err
	}
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EEXIST) {
		return errors.Join(errMissing, err)
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		msg := strings.ToLower(string(exit.Stderr))
		if strings.Contains(msg, "no such file or directory") || strings.Contains(msg, "no chain/target/match") || strings.Contains(msg, "does a matching rule exist") || strings.Contains(msg, "file exists") {
			return errors.Join(errMissing, err)
		}
	}
	return err
}
