//go:build linux && !android

package netown

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const backoffFactor = 2

// Temporary reports whether the same operation may succeed later without
// any change by a person.
func Temporary(err error) bool {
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
	for _, cause := range []error{context.DeadlineExceeded, unix.EINTR, unix.ENOBUFS, unix.EAGAIN, unix.EBUSY, unix.EMFILE, unix.ENFILE, unix.ENOMEM, ErrMissing, ErrTemporary} {
		if errors.Is(err, cause) {
			return true
		}
	}
	var n net.Error
	return errors.As(err, &n) && n.Timeout()
}

// Bounded repeats try after temporary errors, within CommandTimeout.
func Bounded(ctx context.Context, try func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	const maxDelay = 250 * time.Millisecond
	const initialDelay = 10 * time.Millisecond
	for delay := initialDelay; ; delay = min(backoffFactor*delay, maxDelay) {
		err := try(ctx)
		if !Temporary(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(delay):
		}
	}
}

// RestoreTables applies a script in the syntax of iptables-save. Tool is
// the name without the suffix -restore. It waits for the lock of the
// tables if this release of the tool can.
func RestoreTables(ctx context.Context, tool, script string) error {
	wait := true
	return Bounded(ctx, func(ctx context.Context) error {
		args := []string{"--noflush"}
		if wait {
			args = append(args, "-w", "1")
		}
		_, err := Command(ctx, script, tool+"-restore", args...)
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

// MutationError adds ErrMissing to an error that a concurrent reload
// explains. The reload can remove a dependency between readback and
// application. Reinspect before deciding whether any identity is foreign.
func MutationError(err error) error {
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrToolMissing) {
		return err
	}
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EEXIST) {
		return errors.Join(ErrMissing, err)
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		msg := strings.ToLower(string(exit.Stderr))
		if strings.Contains(msg, "no such file or directory") || strings.Contains(msg, "no chain/target/match") || strings.Contains(msg, "does a matching rule exist") || strings.Contains(msg, "file exists") {
			return errors.Join(ErrMissing, err)
		}
	}
	return err
}

// CommandTimeout limits one tool or netlink exchange.
const CommandTimeout = 4 * time.Second

// Command runs one administration tool and returns its output. Names
// outside the closed list of tools yield ErrInvalid. Under [WithListings] it
// runs a listing of the rules once.
func Command(ctx context.Context, stdin, name string, args ...string) (string, error) {
	if l, ok := ctx.Value(listingsKey{}).(*listings); ok {
		return l.run(stdin, name, args, func() (string, error) { return command(ctx, stdin, name, args) })
	}
	return command(ctx, stdin, name, args)
}

func command(ctx context.Context, stdin, name string, args []string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	cmd := adminCommand(cctx, name)
	if cmd == nil {
		return "", ErrInvalid
	}
	cmd.Args = append(cmd.Args, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.Output()
	if err != nil {
		if ctxErr := cctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("%s: %w", name, ctxErr)
		}
		return "", Diagnostic(name, err)
	}
	return string(b), nil
}

// Use a closed list of executable names. Each variant needs its own
// argv[0] because a distribution may use one multicall binary.
func adminCommand(ctx context.Context, name string) *exec.Cmd {
	switch name {
	case nftTool:
		return exec.CommandContext(ctx, nftTool)
	case "iptables-save":
		return exec.CommandContext(ctx, "iptables-save")
	case "iptables-restore":
		return exec.CommandContext(ctx, "iptables-restore")
	case "iptables-legacy-save":
		return exec.CommandContext(ctx, "iptables-legacy-save")
	case "iptables-legacy-restore":
		return exec.CommandContext(ctx, "iptables-legacy-restore")
	case "iptables-nft-save":
		return exec.CommandContext(ctx, "iptables-nft-save")
	case "iptables-nft-restore":
		return exec.CommandContext(ctx, "iptables-nft-restore")
	case "ip6tables-save":
		return exec.CommandContext(ctx, "ip6tables-save")
	case "ip6tables-restore":
		return exec.CommandContext(ctx, "ip6tables-restore")
	case "ip6tables-legacy-save":
		return exec.CommandContext(ctx, "ip6tables-legacy-save")
	case "ip6tables-legacy-restore":
		return exec.CommandContext(ctx, "ip6tables-legacy-restore")
	case "ip6tables-nft-save":
		return exec.CommandContext(ctx, "ip6tables-nft-save")
	case "ip6tables-nft-restore":
		return exec.CommandContext(ctx, "ip6tables-nft-restore")
	}
	return nil
}

// Diagnostic wraps an error in a [CheckError] for the object, unless it is one.
func Diagnostic(object string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*CheckError](err); ok {
		return err
	}
	reason := ErrCheckFailed
	switch {
	case errors.Is(err, exec.ErrNotFound):
		reason = ErrToolMissing
	case errors.Is(err, fs.ErrPermission):
		reason = ErrPermissionDenied
	default:
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			stderr := strings.ToLower(string(exit.Stderr))
			if strings.Contains(stderr, "permission denied") || strings.Contains(stderr, "operation not permitted") || strings.Contains(stderr, "must be root") {
				reason = ErrPermissionDenied
			}
		}
	}
	return &CheckError{Reason: reason, Object: object, Err: err}
}
